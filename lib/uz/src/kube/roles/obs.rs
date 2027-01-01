// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `obs`: metrics, logs and alerts for the cluster, with no Prometheus
//! server and no UI: everything is queryable over the Kubernetes API, so an
//! agent with kubectl can read it.
//!
//! ```text
//! node-exporter      ─┐
//! the edge's nodes   ─┤  (node_exporter on the host, run by uzcoded)
//! kube-state-metrics ─┼─► VictoriaMetrics ◄── vmalert ──► Alertmanager ──► mail (Stalwart)
//! your apps /metrics ─┘   (scrapes + stores)    └──► your webhook   ▲
//!                                                                   │
//! container logs ──► victoria-logs-collector ──► VictoriaLogs ◄── vmalert-logs
//! the edge's logs ──► uzcoded (on the host) ────────┤
//! Falco's events ───► uzcoded (every node) ─────────┘
//! ```
//!
//! Seven helm releases from the `vm` and `prometheus-community` chart
//! repositories, and Alertmanager with `obs_alert_mail`: the two
//! collectors in `obs-agents`, the rest in `obs`.
//! VictoriaMetrics and VictoriaLogs keep their data on Hetzner Cloud Volumes from
//! [`hcloud_csi`](super::hcloud_csi), in two different locations, so losing
//! a location loses metrics or logs, never both. Metrics go to the primary
//! location (`hcloud-volumes`), logs to the next location with the most
//! Hetzner Cloud workers (`hcloud-volumes-<location>`). Each store can move
//! to any Hetzner worker in its location and keep its data. They run on
//! worker nodes only; the two collectors run on every node but those of
//! the ingress zone, whose daemons do their work from the host, and of the
//! workspace and ci zones, where untrusted code runs. Removing a
//! release leaves its volume; only deleting the claim deletes it.
//!
//! Everything in `obs` runs under restricted Pod Security, as numbered
//! users with no capabilities. The collectors can't: they read the host's
//! `/proc`, `/sys` and `/var/log`, so `obs-agents` is labelled
//! `privileged`, and kept off the ingress nodes, where the internet lands:
//! no pod there runs but under `restricted` (#26). A cluster from before
//! has them in `obs`; the role moves them. One from before #25 and #26 has
//! `obs-agents` labelled `uzcode.ai/zone=ingress` with both collectors on
//! the ingress nodes: each leaves them once the daemons there do its work
//! (below), and then the label goes, never to come back.
//!
//! The ingress nodes, where the internet lands, ship their logs without
//! vl-collector, a privileged pod with a token that reads every pod spec
//! (#25): the daemon there (`uzcoded`'s logs module) tails the containers'
//! logs and the journal itself and writes them to VictoriaLogs, whose
//! Service names the zone that does so ([`HOST_LOGS_ANNOTATION`]). Its
//! lines carry namespace, pod and container (no pod labels), and `host`
//! and `collector: uzcoded`. vl-collector leaves the ingress nodes once
//! every one of them is seen shipping, so there is no gap: until then it
//! stays, and a sync says which nodes it waits for.
//!
//! Their node metrics come from the host too (#26): the daemon there
//! (`uzcoded`'s metrics module) runs Debian's node_exporter, the same
//! program as the pod with the chart's filters, so the metrics have the
//! same names. It listens on the node's own address on the pod network at
//! [`HOST_METRICS_PORT`], and the host firewall lets VictoriaMetrics' pods
//! in there and nobody else. VictoriaMetrics' Service names the zone that
//! does so ([`HOST_METRICS_ANNOTATION`]), and VictoriaMetrics scrapes those
//! addresses as the `node-exporter-hosts` job, with each one's `node`
//! label. node-exporter leaves the ingress nodes once every one of them is
//! scraped, so there is no gap either.
//!
//! Every node watches itself with Falco, on the host (#31, `uzcoded`'s
//! runtime module), and sends its events to VictoriaLogs too: the Service
//! says so to every node ([`RUNTIME_ANNOTATION`]). Each is a line with
//! `journal.identifier: falco` and its rule, priority and output fields
//! (`falco.rule`, `falco.k8s.pod.name`, `falco.proc.cmdline`, ...), and a
//! second vmalert, `vmalert-logs`, which asks VictoriaLogs, fires
//! `RuntimeDetection` for every rule that matched in the last minute, with
//! the node, rule, priority, namespace and pod as labels. Falco's own
//! heartbeat ("Falco internal: metrics snapshot", every 15 minutes) is how
//! `obs/verify` sees every node is watched.
//!
//! Every node checks itself with kube-bench's k3s profile every 6 hours
//! (#32, `uzcoded`'s bench module), and its results come the same way: a
//! line per check with `journal.identifier: kube-bench` and `bench.id`,
//! `bench.status`, ..., and a summary line (`bench.summary: true`) per run.
//! `vmalert-logs` fires `KubeBenchRegression` for every check whose latest
//! result on a node fails where it passed before (`bench.regressed`), until
//! a run finds it passing again; `obs/verify` names a node with no summary in the last
//! [`BENCH_WINDOW`].
//!
//! `vmalert-logs` also fires `BreakGlass` for every change made on IAM's
//! database through `kubectl exec` (`uz-iam iam`, #207), which IAM's
//! server writes in its audit log ([`break_glass_rules`]).
//!
//! Every node sends its k3s, `uzcoded`, systemd and kernel journal too
//! (#253), tagged with its `host` and `journal.identifier` (`k3s`,
//! `uzcoded`, `systemd`, `kernel`), so `host:controllers-*
//! journal.identifier:k3s "leaderelection lost"` reads why a k3s died, and
//! `vmalert-logs` fires `K3sExited` when one exits on its own
//! ([`k3s_rules`]).
//!
//! `vmalert-logs` fires `MeshCertificateEnding` when a gate or a caller of
//! the mesh serves a certificate with less than a day left (#276), which
//! each says in its log ([`mesh_rules`]).
//!
//! Neither namespace takes a connection but what its pods need (#24,
//! [`netpol`]): VictoriaLogs takes vl-collector's writes and every node's
//! host's ([`netpol::hosts`]), the stores and both vmalerts take the API
//! server's proxy, and `obs-agents` takes nothing.
//!
//! VictoriaMetrics scrapes the apiserver, the kubelets (cAdvisor too), and
//! every Service or Pod with the `prometheus.io/scrape: "true"` and
//! `prometheus.io/port` annotations, so your own apps only need those two.
//!
//! Variables (`-e` or the user config):
//!
//! * `obs_enabled`: set it to true to have the role. Without it the role
//!   does nothing.
//! * `obs_metrics_size`, `obs_logs_size`: the volume sizes (default: 10Gi,
//!   Hetzner's smallest). They can grow later, never shrink.
//! * `obs_metrics_retention`, `obs_logs_retention`: how long to keep them
//!   (default: 7d each). Logs also make room by themselves when their
//!   volume is 80% full. Metrics don't: VictoriaMetrics drops a month only
//!   once all of it is past the retention, so it holds up to the retention
//!   and a month more, and goes read-only when its volume fills. The
//!   `MetricsVolumeFilling` alert fires at 80% (`MetricsVolumeFullSoon`
//!   when the last day's pace fills it within 3 days, `LogsVolumeFilling`
//!   at 90%), and `obs/verify` fails at 85% (logs: 90%), so size the two
//!   to each other before that.
//! * `obs_scrape_interval`: how often VictoriaMetrics scrapes each target
//!   (default: 1m). Each scrape is a sample on disk, so this is the other
//!   way to make the volume last.
//! * `obs_metrics_location`, `obs_logs_location`: where each store keeps
//!   its volume, e.g. `fsn1` and `hel1`. Both need a Hetzner Cloud worker.
//!   With a single such location, set `obs_logs_location` to it to keep
//!   both stores there; the role won't do that on its own.
//! * `obs_alert_mail`: who gets firing alerts by mail, one address or a
//!   comma-separated few (#213). Both vmalerts send them to Alertmanager
//!   (an eighth release, in `obs`), which mails them through the cluster's
//!   own Stalwart (the [`mail`](super::mail) role, `mail_host`): from its
//!   pod's 127.0.0.1:465, through its caller gate ([`alerts_caller`]) to
//!   Stalwart's gate by its certificate, the TLS inside still checked for
//!   `mail_host`. It logs in as `obs_alert_mail_from` (default:
//!   `alerts@<the mail host's zone>`), an account the role makes on
//!   Stalwart itself, with a random password kept in
//!   obs/alertmanager-smtp; deleting that Secret gives the account a new
//!   one. A firing alert mails at once and again every 12 hours, and once
//!   more when it's resolved.
//! * `obs_alert_webhook`: where vmalert sends firing alerts, as
//!   Alertmanager would get them: a POST of a JSON list of alerts to
//!   `<url>/api/v2/alerts`; with `obs_alert_mail` too, they go to both.
//!   With neither, alerts are only evaluated, and kept in VictoriaMetrics
//!   as the `ALERTS` series: `obs/report` warns and `obs/verify` fails, as
//!   nobody would hear of them.
//! * `obs_alert_groups`: more vmalert rule groups, in the Prometheus rules
//!   format, next to the built-in `cluster` group. `vmalert-logs` sends
//!   its alerts to the same webhook.
//! * `obs_dashboards_dir`: where your vmui dashboards are, one `.json` file
//!   each (default: `dashboards` next to the chart values, in
//!   `~/.config/uzcode/kube/<context>`).
//!
//! With the [`rustfs`](super::rustfs) role, vmui gets dashboards you keep in
//! code. The role checks and uploads them to the `obs-dashboards` bucket,
//! next to a built-in `cluster.json` (a file of yours by that name replaces
//! it), and a sidecar of VictoriaMetrics copies the bucket to
//! `-vmui.customDashboardsPath` every minute with a read-only key of its
//! own, kept in obs/vmui-dashboards-s3. It reaches RustFS through a caller
//! gate in its pod ([`mesh::Caller`], #191) on 127.0.0.1:9000, by
//! VictoriaMetrics' certificate, and RustFS takes obs on its gate's port
//! only. The role never deletes from the
//! bucket, so `uz fs cp` works too, and `uz fs rm` takes one away.
//! The format: <https://github.com/VictoriaMetrics/VictoriaMetrics/tree/master/app/vmui/packages/vmui/public/dashboards>.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::modules::copy;
use crate::configure::vars::Vars;
use crate::fs::{self, Store};
use crate::kube::cluster::{CONTROL_PLANE, Cluster, Node, ZONE_INGRESS, ZONE_TAINT_KEY};
use crate::kube::remote::{kubectl_json, port_forward};
use crate::kube::roles::controllers;
use crate::kube::roles::forgejo::bytes;
use crate::kube::roles::hcloud_csi::{
    self, DRIVER, GENERIC_CLASS, Layout, PROVIDER, PROVIDER_KEY, TOPOLOGY_KEY,
};
use crate::kube::roles::netpol::{self, Peers};
use crate::kube::roles::{mail, mesh, rustfs};
use crate::kube::{
    apply, files_dir, get_json, helm, helm_repo, kubectl, restricted_container, restricted_pod,
    unset, var,
};
use crate::password::{self, Charset};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const NAMESPACE: &str = "obs";
/// Where the collectors run, which need the host (see the module docs).
pub const AGENTS_NAMESPACE: &str = "obs-agents";
/// Who VictoriaMetrics, VictoriaLogs, vmalert and the dashboards sidecar
/// run as: the VictoriaLogs chart's default, the others' images run as
/// root without one. What the stores kept as root before becomes this
/// user's group's the first time they start so.
const UID: u32 = 1000;
const VM_REPO: &str = "vm";
const VM_REPO_URL: &str = "https://victoriametrics.github.io/helm-charts/";
const PROM_REPO: &str = "prometheus-community";
const PROM_REPO_URL: &str = "https://prometheus-community.github.io/helm-charts";

const METRICS: &str = "vmsingle";
const METRICS_CLAIM: &str = "vmsingle-data";
const METRICS_PORT: u16 = 8428;
pub const LOGS: &str = "vlsingle";
const LOGS_CLAIM: &str = "vlsingle-data";
pub const LOGS_PORT: u16 = 9428;
const COLLECTOR: &str = "vl-collector";
/// On VictoriaLogs' Service: the zones whose nodes send it their logs from
/// the host, read by the daemon's logs module there
/// (`uz_daemon::daemon::logs::ANNOTATION`, #25).
pub const HOST_LOGS_ANNOTATION: &str = "uzcode.ai/host-logs";
/// On the same Service: the zones whose nodes send it their Falco events,
/// `*` for every node, read by the daemon's logs module
/// (`uz_daemon::daemon::logs::RUNTIME_ANNOTATION`, #31).
pub const RUNTIME_ANNOTATION: &str = "uzcode.ai/runtime-events";
/// The vmalert that asks VictoriaLogs.
const LOG_ALERTS: &str = "vmalert-logs";
/// Falco's heartbeat rule: not something it detected.
const FALCO_HEARTBEAT: &str = "Falco internal: metrics snapshot";
/// How far back kube-bench's results are looked for: a node's daemon runs
/// it every 6 hours (`uz_daemon::daemon::bench::INTERVAL`), and a run on a
/// controller takes a few minutes.
const BENCH_WINDOW: &str = "6h30m";
const NODE_EXPORTER: &str = "node-exporter";
/// On VictoriaMetrics' Service: the zones whose nodes serve their node
/// metrics from the host, read by the daemon's metrics module there
/// (`uz_daemon::daemon::metrics::ANNOTATION`, #26).
pub const HOST_METRICS_ANNOTATION: &str = "uzcode.ai/host-metrics";
/// Where they serve them, on their own pod-network address
/// (`uz_daemon::daemon::metrics::PORT`).
pub const HOST_METRICS_PORT: u16 = 9110;
/// The scrape job that reads them.
const HOST_METRICS_JOB: &str = "node-exporter-hosts";
/// The daemon's lines say so in their `collector` field.
const HOST_COLLECTOR: &str = "uzcoded";
const ALERTS_PORT: u16 = 8880;
/// Where both vmalerts send their alerts with `obs_alert_mail` (#213),
/// which mails them.
const ALERTMANAGER: &str = "alertmanager";
const ALERTMANAGER_PORT: u16 = 9093;
/// Who it runs as: its image's user, `nobody`.
const ALERTMANAGER_UID: u32 = 65534;
/// The password of the mail account it sends from, in `password`.
const ALERT_MAIL_SECRET: &str = "alertmanager-smtp";
const ALERT_MAIL_DIR: &str = "/etc/alertmanager-smtp";
/// What an alert's mail starts its subject with.
const ALERT_SUBJECT: &str = "[{{ .Status | toUpper }}{{ if eq .Status \"firing\" }}:{{ .Alerts.Firing | len }}{{ end }}] {{ .GroupLabels.alertname }}";

/// VictoriaLogs drops its oldest logs once its volume is this full (in
/// percent), so it sits just under it.
const LOGS_TRIM_PERCENT: u8 = 80;
/// How full VictoriaMetrics' volume gets before `MetricsVolumeFilling`
/// fires (#212): it wants 20% free to merge its parts.
const METRICS_FULL_ALERT: f64 = 0.80;
/// And before `obs/verify` fails.
const METRICS_FULL_VERIFY: f64 = 0.85;
/// How full VictoriaLogs' volume gets before `LogsVolumeFilling` fires and
/// `obs/verify` fails: past [`LOGS_TRIM_PERCENT`], its trimming isn't
/// keeping up.
const LOGS_FULL: f64 = 0.90;
/// VictoriaMetrics goes read-only with less free than this on its volume:
/// `-storage.minFreeDiskSpaceBytes`, its default.
const METRICS_MIN_FREE: u64 = 100_000_000;

/// The bucket the dashboards are kept in, also the user that reads it.
const DASHBOARDS: &str = "obs-dashboards";
const DASHBOARDS_POLICY: &str = "obs-dashboards-read";
const DASHBOARDS_SECRET: &str = "vmui-dashboards-s3";
const DASHBOARDS_PATH: &str = "/dashboards";
const RCLONE_IMAGE: &str = "rclone/rclone:1.75.1";
/// The dashboard every cluster gets.
const BUILT_IN: &[(&str, &str)] = &[("cluster.json", include_str!("obs-dashboards/cluster.json"))];

/// One helm release of the stack.
#[derive(Debug, Clone)]
pub struct Release {
    /// The release name, also its resources' name (`fullnameOverride`).
    pub name: &'static str,
    /// `<repo>/<chart>`.
    pub chart: &'static str,
    /// The chart version this role was written against.
    pub version: &'static str,
    /// The task that installs it, `obs/<step>`.
    pub step: &'static str,
    pub title: &'static str,
    /// Whether it runs on every node (a DaemonSet) rather than once.
    pub daemon: bool,
}

pub const RELEASES: &[Release] = &[
    Release {
        name: NODE_EXPORTER,
        chart: "prometheus-community/prometheus-node-exporter",
        version: "4.59.0",
        step: "node-exporter",
        title: "Run node-exporter on every node off the edge",
        daemon: true,
    },
    Release {
        name: "kube-state-metrics",
        chart: "prometheus-community/kube-state-metrics",
        version: "8.6.0",
        step: "kube-state-metrics",
        title: "Run kube-state-metrics",
        daemon: false,
    },
    Release {
        name: METRICS,
        chart: "vm/victoria-metrics-single",
        version: "0.48.0",
        step: "metrics",
        title: "Run VictoriaMetrics on its Hetzner Volume",
        daemon: false,
    },
    Release {
        name: "vmalert",
        chart: "vm/victoria-metrics-alert",
        version: "0.50.0",
        step: "alerts",
        title: "Run vmalert against VictoriaMetrics",
        daemon: false,
    },
    Release {
        name: LOG_ALERTS,
        chart: "vm/victoria-metrics-alert",
        version: "0.50.0",
        step: "log-alerts",
        title: "Run vmalert against VictoriaLogs: alerts on Falco's events, kube-bench's regressions, IAM's break-glass changes, k3s's exits and the mesh's certificates",
        daemon: false,
    },
    Release {
        name: ALERTMANAGER,
        chart: "prometheus-community/alertmanager",
        version: "2.0.1",
        step: "alertmanager",
        title: "Run Alertmanager, mailing firing alerts through the cluster's Stalwart",
        daemon: false,
    },
    Release {
        name: LOGS,
        chart: "vm/victoria-logs-single",
        version: "0.13.10",
        step: "logs",
        title: "Run VictoriaLogs on its Hetzner Volume",
        daemon: false,
    },
    Release {
        name: COLLECTOR,
        chart: "vm/victoria-logs-collector",
        version: "0.3.8",
        step: "log-collector",
        title: "Collect container logs on every node",
        daemon: true,
    },
];

impl Release {
    /// The namespace it runs in.
    pub fn namespace(&self) -> &'static str {
        if self.daemon {
            AGENTS_NAMESPACE
        } else {
            NAMESPACE
        }
    }

    /// The chart's name, as `helm list` shows it with its version.
    fn chart_name(&self) -> &str {
        self.chart.split_once('/').map_or(self.chart, |(_, c)| c)
    }
}

/// What the user decided, from the variables.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub enabled: bool,
    pub metrics_size: String,
    pub logs_size: String,
    pub metrics_retention: String,
    pub logs_retention: String,
    /// How often VictoriaMetrics scrapes each target.
    pub scrape_interval: String,
    pub placement: Placement,
    pub webhook: Option<String>,
    /// Who gets firing alerts by mail (`obs_alert_mail`).
    pub alert_mail: Option<String>,
    /// The account they're sent from (`obs_alert_mail_from`).
    pub alert_mail_from: String,
    /// The cluster's mail server (`mail_host`), which sends them.
    pub mail_host: Option<String>,
    /// The kube context, which the mails name.
    pub context: String,
    pub alert_groups: Vec<Value>,
    /// Whether the rustfs role runs, which keeps the dashboards.
    pub rustfs: bool,
    pub dashboards_dir: PathBuf,
    /// vl-collector still runs on the ingress nodes: not all of them ship
    /// their logs from the host yet (#25).
    pub collector_on_edge: bool,
    /// node-exporter still runs on the ingress nodes: not all of them are
    /// scraped from the host yet (#26).
    pub node_exporter_on_edge: bool,
    /// The ingress nodes and where VictoriaMetrics scrapes their host's
    /// metrics (`<pod-network address>:9110`, [`edge_targets`]).
    pub edge_hosts: Vec<(String, String)>,
}

/// Where each store keeps its volume, from the hcloud_csi [`Layout`].
#[derive(Debug, Clone, Default)]
pub struct Placement {
    pub metrics: Option<String>,
    pub logs: Option<String>,
    pub metrics_class: String,
    pub logs_class: String,
    /// The Hetzner Cloud workers per location, where the stores can run.
    pub workers: BTreeMap<String, Vec<String>>,
    /// What has to be fixed before anything is installed.
    pub problems: Vec<String>,
}

impl Placement {
    /// Metrics in `metrics` (default: the primary location), logs in `logs`
    /// (default: the location with the most workers after that one).
    pub fn new(layout: &Layout, metrics: Option<&str>, logs: Option<&str>) -> Placement {
        let mut p = Placement::default();
        // Not the ingress zone, which runs the Envoys alone.
        for n in layout
            .nodes
            .iter()
            .filter(|n| !n.robot && !n.control_plane && !n.ingress)
        {
            if let Some(loc) = &n.location {
                p.workers
                    .entry(loc.clone())
                    .or_default()
                    .push(n.name.clone());
            }
        }
        let known = p.workers.keys().cloned().collect::<Vec<_>>().join(", ");
        let mut asked = |var: &str, raw: Option<&str>| -> Option<Option<String>> {
            let raw = raw?;
            match hcloud_csi::location(raw).filter(|l| p.workers.contains_key(l)) {
                Some(l) => Some(Some(l)),
                None => {
                    p.problems.push(format!(
                        "{var} '{raw}' has no Hetzner Cloud worker; pick one of: {known}"
                    ));
                    Some(None)
                }
            }
        };
        let metrics_asked = asked("obs_metrics_location", metrics);
        let logs_asked = asked("obs_logs_location", logs);
        // The locations with the most workers first, then by name.
        let mut ranked: Vec<&String> = p.workers.keys().collect();
        ranked.sort_by_key(|l| std::cmp::Reverse(p.workers[*l].len()));
        p.metrics = metrics_asked.unwrap_or_else(|| {
            layout
                .primary
                .clone()
                .filter(|l| p.workers.contains_key(l))
                .or_else(|| ranked.first().map(|l| l.to_string()))
        });
        p.logs = logs_asked.unwrap_or_else(|| {
            ranked
                .iter()
                .find(|l| Some(l.as_str()) != p.metrics.as_deref())
                .map(|l| l.to_string())
        });
        if logs.is_none()
            && p.logs.is_none()
            && let Some(m) = &p.metrics
        {
            p.problems.push(format!(
                "{m} is the only location with Hetzner Cloud workers, and logs go to another \
                 one than metrics: add a worker in another location, or keep both in {m} \
                 with obs_logs_location: {m}"
            ));
        }
        if p.workers.is_empty() {
            p.problems.push(
                "VictoriaMetrics and VictoriaLogs run on Hetzner Cloud workers only, and \
                 there is none"
                    .into(),
            );
        }
        let class = |loc: &Option<String>| {
            loc.as_deref()
                .map_or_else(|| GENERIC_CLASS.to_string(), |l| layout.class(l))
        };
        p.metrics_class = class(&p.metrics);
        p.logs_class = class(&p.logs);
        p
    }
}

impl Settings {
    /// `files` is where the chart values go.
    pub fn load(vars: &Vars, layout: &Layout, files: &Path) -> Result<Settings> {
        let webhook: Option<String> = var(vars, "obs_alert_webhook")?;
        let webhook = webhook
            .map(|w| w.trim().trim_end_matches('/').to_string())
            .filter(|w| !w.is_empty());
        if let Some(w) = &webhook
            && !w.starts_with("http://")
            && !w.starts_with("https://")
        {
            bail!("obs_alert_webhook must be an http:// or https:// URL, not {w}");
        }
        let alert_mail = var::<String>(vars, "obs_alert_mail")?
            .map(|to| {
                to.split(',')
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|to| !to.is_empty());
        for to in alert_mail.iter().flat_map(|to| to.split(", ")) {
            crate::mail::manage::address(to).with_context(|| format!("obs_alert_mail has {to}"))?;
        }
        let mail_host = var::<String>(vars, "mail_host")?
            .map(|h| h.trim().trim_end_matches('.').to_lowercase())
            .filter(|h| !h.is_empty());
        let alert_mail_from = match var::<String>(vars, "obs_alert_mail_from")? {
            Some(from) => {
                let (local, domain) = crate::mail::manage::address(&from)
                    .context("obs_alert_mail_from has to be an address")?;
                format!("{local}@{domain}")
            }
            None => {
                let host = mail_host.as_deref().unwrap_or("mail.example.com");
                let zone = host.split_once('.').map_or(host, |(_, zone)| zone);
                format!("alerts@{zone}")
            }
        };
        Ok(Settings {
            enabled: var(vars, "obs_enabled")?.unwrap_or(false),
            metrics_size: var(vars, "obs_metrics_size")?.unwrap_or_else(|| "10Gi".into()),
            logs_size: var(vars, "obs_logs_size")?.unwrap_or_else(|| "10Gi".into()),
            // A week is enough to look back on (uzcode/uzcode#197).
            metrics_retention: var(vars, "obs_metrics_retention")?.unwrap_or_else(|| "7d".into()),
            logs_retention: var(vars, "obs_logs_retention")?.unwrap_or_else(|| "7d".into()),
            // Not the chart's 15s: a quarter of the samples, and every
            // rule and dashboard looks at 5m or more.
            scrape_interval: var(vars, "obs_scrape_interval")?.unwrap_or_else(|| "1m".into()),
            placement: Placement::new(
                layout,
                var::<String>(vars, "obs_metrics_location")?.as_deref(),
                var::<String>(vars, "obs_logs_location")?.as_deref(),
            ),
            webhook,
            alert_mail,
            alert_mail_from,
            mail_host,
            context: String::new(),
            alert_groups: var(vars, "obs_alert_groups")?.unwrap_or_default(),
            rustfs: var::<String>(vars, "rustfs_host")?.is_some_and(|h| !h.trim().is_empty()),
            dashboards_dir: match var::<String>(vars, "obs_dashboards_dir")? {
                Some(d) => match d.strip_prefix("~/") {
                    Some(rest) => vars.home.join(rest),
                    None => PathBuf::from(d),
                },
                None => files.join("dashboards"),
            },
            collector_on_edge: false,
            node_exporter_on_edge: false,
            edge_hosts: Vec::new(),
        })
    }

    /// Whether firing alerts are mailed: someone to mail them to, and the
    /// cluster's Stalwart to send them.
    pub fn mails(&self) -> bool {
        self.alert_mail.is_some() && self.mail_host.is_some()
    }

    /// Where the vmalerts send firing alerts, Alertmanager's API under
    /// each: none when nobody would hear of them.
    pub fn notifiers(&self) -> Vec<String> {
        let mut urls: Vec<String> = self.webhook.iter().cloned().collect();
        if self.mails() {
            urls.push(format!("http://{ALERTMANAGER}:{ALERTMANAGER_PORT}"));
        }
        urls
    }

    /// Points a vmalert's `server` values at [`Self::notifiers`], or at
    /// nothing.
    fn notify(&self, server: &mut Value) {
        match self.notifiers().as_slice() {
            [] => server["extraArgs"]["notifier.blackhole"] = json!(true),
            [one] => server["notifier"] = json!({"url": one}),
            many => server["notifier"] = json!({"url": many}),
        }
    }

    /// Alertmanager's config: every alert to [`Self::alert_mail`], grouped
    /// by its name, through the caller gate to Stalwart.
    fn alertmanager_config(&self) -> Value {
        let from = &self.alert_mail_from;
        json!({
            "route": {
                "receiver": "mail",
                "group_by": ["alertname"],
                "group_wait": "30s",
                // A group already mailed about waits this long before the
                // next mail on it: flapping alerts batch up instead of
                // mailing on every change.
                "group_interval": "15m",
                "repeat_interval": "12h",
            },
            "receivers": [{"name": "mail", "email_configs": [{
                "to": self.alert_mail.as_deref().unwrap_or_default(),
                "from": format!("{} alerts <{from}>", self.context),
                // The caller gate's end; implicit TLS, as on 465.
                "smarthost": format!("127.0.0.1:{}", mail::SUBMISSIONS_PORT),
                "auth_username": from,
                "auth_password_file": format!("{ALERT_MAIL_DIR}/password"),
                "tls_config": {"server_name": self.mail_host.as_deref().unwrap_or_default()},
                "send_resolved": true,
                "headers": {"Subject": format!("{ALERT_SUBJECT} on {}", self.context)},
            }]}],
        })
    }

    /// The two claims, at these sizes.
    pub fn claims(&self, metrics_size: &str, logs_size: &str) -> Value {
        let claim = |name: &str, class: &str, size: &str| {
            json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": name, "namespace": NAMESPACE},
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": class,
                    "resources": {"requests": {"storage": size}},
                },
            })
        };
        json!({
            "apiVersion": "v1",
            "kind": "List",
            "items": [
                claim(METRICS_CLAIM, &self.placement.metrics_class, metrics_size),
                claim(LOGS_CLAIM, &self.placement.logs_class, logs_size),
            ],
        })
    }

    /// The chart values of `release`.
    pub fn values(&self, release: &Release) -> Value {
        // Workers only, and Hetzner Cloud ones, which volumes reach.
        let on_volume_workers = json!({"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
            "nodeSelectorTerms": [{"matchExpressions": [
                {"key": CONTROL_PLANE, "operator": "DoesNotExist"},
                {"key": PROVIDER_KEY, "operator": "In", "values": [PROVIDER]},
            ]}]
        }}});
        let scrape = |port: u16| json!({"prometheus.io/scrape": "true", "prometheus.io/port": port.to_string()});
        // The exporter charts annotate their Service for scraping already;
        // the default scrape config also wants the port.
        let port = |port: u16| json!({"prometheus.io/port": port.to_string()});
        let metrics_url = format!("http://{METRICS}:{METRICS_PORT}");
        // The VictoriaMetrics charts' way to say it: `enabled` and the
        // context itself.
        let restricted = |mut sc: Value| {
            sc["enabled"] = json!(true);
            sc
        };
        let pod_sc = restricted(restricted_pod(UID));
        let container_sc = restricted(restricted_container());
        match release.name {
            NODE_EXPORTER => json!({
                "fullnameOverride": release.name,
                // It reads the host, never the API.
                "serviceAccount": {"automountServiceAccountToken": false},
                // Off the edge, whose daemons serve its metrics (#26), once
                // they do.
                "tolerations": collector_tolerations(self.node_exporter_on_edge),
                "service": {"annotations": port(9100)},
            }),
            "kube-state-metrics" => json!({
                "fullnameOverride": release.name,
                "service": {"annotations": port(8080)},
                // Nothing here reads its Secret metrics, and without them its
                // ClusterRole reads no Secret either (#151): the chart builds
                // both --resources and the role from this list.
                "collectorsExclude": ["secrets"],
                // It watches every object of the cluster: it keeps its token
                // (tokens::MAY_MOUNT).
                "automountServiceAccountToken": true,
                // It may stay on the controllers, to say what's off while the
                // workers are.
                "tolerations": [controllers::toleration()],
            }),
            METRICS => {
                let mut server = json!({
                    "fullnameOverride": METRICS,
                    // A Deployment on our own claim, which outlives the release.
                    "mode": "deployment",
                    "retentionPeriod": self.metrics_retention,
                    "persistentVolume": {"enabled": true, "existingClaim": METRICS_CLAIM},
                    // Helm merges `config.global` into the chart's scrape
                    // config, keeping its scrape_configs.
                    "scrape": {
                        "enabled": true,
                        "config": {"global": {"scrape_interval": self.scrape_interval}},
                        "extraScrapeConfigs": self.host_scrapes(),
                    },
                    // The ingress nodes' daemons serve their metrics to it
                    // (#26).
                    "service": {"annotations": {HOST_METRICS_ANNOTATION: ZONE_INGRESS}},
                    // Helm merges these into the chart's own extraArgs. It
                    // reads its scrape config again when the ConfigMap
                    // changes, an ingress node coming or going (#26).
                    "extraArgs": {"promscrape.configCheckInterval": "1m"},
                    // Its scraping finds the targets with Kubernetes service
                    // discovery: it keeps its token (tokens::MAY_MOUNT).
                    "serviceAccount": {"automountToken": true},
                    "affinity": on_volume_workers,
                    "podSecurityContext": pod_sc,
                    "securityContext": container_sc,
                    "resources": {
                        "requests": {"cpu": "100m", "memory": "256Mi"},
                        "limits": {"memory": "1Gi"},
                    },
                });
                if self.rustfs {
                    // Helm merges these into the chart's own extraArgs.
                    server["extraArgs"]["vmui.customDashboardsPath"] = json!(DASHBOARDS_PATH);
                    let caller = dashboards_caller();
                    let mut volumes = vec![json!({"name": "dashboards", "emptyDir": {}})];
                    volumes.extend(caller.volumes());
                    server["extraVolumes"] = json!(volumes);
                    server["extraVolumeMounts"] = json!([
                        {"name": "dashboards", "mountPath": DASHBOARDS_PATH, "readOnly": true},
                    ]);
                    server["extraContainers"] = json!([dashboards_sidecar()]);
                    server["initContainers"] = json!([caller.sidecar()]);
                    let (key, value) = caller.annotation();
                    server["podAnnotations"] = json!({key: value});
                }
                json!({"server": server})
            }
            "vmalert" => {
                let mut server = json!({
                    "fullnameOverride": release.name,
                    "datasource": {"url": metrics_url},
                    // Alert state survives restarts, and firing alerts are
                    // queryable as the ALERTS series.
                    "remoteWrite": {"url": metrics_url},
                    "remoteRead": {"url": metrics_url},
                    "service": {"annotations": scrape(ALERTS_PORT)},
                    "config": {"alerts": {"groups": self.rule_groups()}},
                    // It may stay on the controllers, to alert when the
                    // workers are gone (#151).
                    "tolerations": [controllers::toleration()],
                    "podSecurityContext": pod_sc,
                    "securityContext": container_sc,
                    "resources": {
                        "requests": {"cpu": "20m", "memory": "64Mi"},
                        "limits": {"memory": "256Mi"},
                    },
                });
                self.notify(&mut server);
                // It asks VictoriaMetrics, never the API.
                json!({"server": server, "serviceAccount": {"automountToken": false}})
            }
            LOG_ALERTS => {
                let mut server = json!({
                    "fullnameOverride": release.name,
                    "datasource": {"url": format!("http://{LOGS}:{LOGS_PORT}")},
                    "remoteWrite": {"url": metrics_url},
                    "remoteRead": {"url": metrics_url},
                    "extraArgs": {"rule.defaultRuleType": "vlogs"},
                    "service": {"annotations": scrape(ALERTS_PORT)},
                    "config": {"alerts": {"groups": [runtime_rules(), bench_rules(), break_glass_rules(), k3s_rules(), mesh_rules()]}},
                    // On the workers, with VictoriaLogs: not the controllers.
                    "podSecurityContext": pod_sc,
                    "securityContext": container_sc,
                    "resources": {
                        "requests": {"cpu": "20m", "memory": "64Mi"},
                        "limits": {"memory": "256Mi"},
                    },
                });
                self.notify(&mut server);
                // It asks VictoriaLogs, never the API.
                json!({"server": server, "serviceAccount": {"automountToken": false}})
            }
            ALERTMANAGER => {
                let caller = alerts_caller();
                let (key, value) = caller.annotation();
                let mut volumes = caller.volumes().to_vec();
                volumes.push(json!({"name": "smtp", "secret": {"secretName": ALERT_MAIL_SECRET}}));
                json!({
                    "fullnameOverride": ALERTMANAGER,
                    // It mails, and asks the API nothing: the namespace's
                    // default account, mounting no token.
                    "serviceAccount": {"create": false, "name": "default"},
                    "automountServiceAccountToken": false,
                    // What it has sent is kept in the pod: a new one mails
                    // what's firing once more.
                    "persistence": {"enabled": false},
                    // Its pod rolls when the config changes instead.
                    "configmapReload": {"enabled": false},
                    // One of it: no peers to gossip with.
                    "extraArgs": {"cluster.listen-address": ""},
                    "config": self.alertmanager_config(),
                    // Its caller gate to Stalwart, a native sidecar.
                    "extraInitContainers": [caller.sidecar()],
                    "extraVolumes": volumes,
                    "extraVolumeMounts": [
                        {"name": "smtp", "mountPath": ALERT_MAIL_DIR, "readOnly": true},
                    ],
                    "podAnnotations": {key: value},
                    "podSecurityContext": restricted_pod(ALERTMANAGER_UID),
                    "service": {"annotations": scrape(ALERTMANAGER_PORT)},
                    // With vmalert, which may stay on the controllers.
                    "tolerations": [controllers::toleration()],
                    "resources": {
                        "requests": {"cpu": "10m", "memory": "32Mi"},
                        "limits": {"memory": "128Mi"},
                    },
                })
            }
            LOGS => json!({
                // It stores what it's sent and asks the API nothing: the
                // namespace's default account, mounting no token.
                "serviceAccount": {"create": false, "name": "default", "automountToken": false},
                "server": {
                    "fullnameOverride": LOGS,
                    "mode": "deployment",
                    "retentionPeriod": self.logs_retention,
                    // Old logs go before the volume fills up.
                    "retentionMaxDiskUsagePercent": LOGS_TRIM_PERCENT,
                    "persistentVolume": {"enabled": true, "existingClaim": LOGS_CLAIM},
                    "affinity": on_volume_workers,
                    "podSecurityContext": pod_sc,
                    "securityContext": container_sc,
                    "service": {"annotations": {
                        "prometheus.io/scrape": "true",
                        "prometheus.io/port": LOGS_PORT.to_string(),
                        // The ingress nodes' daemons write here (#25),
                        // and every node's its Falco events (#31).
                        HOST_LOGS_ANNOTATION: ZONE_INGRESS,
                        RUNTIME_ANNOTATION: "*",
                    }},
                    "resources": {
                        "requests": {"cpu": "50m", "memory": "128Mi"},
                        "limits": {"memory": "1Gi"},
                    },
                },
            }),
            COLLECTOR => json!({
                "fullnameOverride": release.name,
                "remoteWrite": [{"url": format!("http://{LOGS}.{NAMESPACE}.svc:{LOGS_PORT}")}],
                // It adds each line's pod, namespace and labels from the
                // API: it keeps its token (tokens::MAY_MOUNT).
                "serviceAccount": {"automount": true},
                // Off the edge, whose daemons ship its logs (#25), once
                // they do.
                "tolerations": collector_tolerations(self.collector_on_edge),
            }),
            other => unreachable!("no values for {other}"),
        }
    }

    /// The ingress nodes' own node metrics, served from the host (#26), as
    /// VictoriaMetrics' scrape configs: one static job with each node's
    /// address on the pod network, labelled with its `node` and `service`
    /// as node-exporter's pods are. None without an ingress node.
    fn host_scrapes(&self) -> Value {
        if self.edge_hosts.is_empty() {
            return json!([]);
        }
        let targets: Vec<Value> = self
            .edge_hosts
            .iter()
            .map(|(node, target)| {
                json!({"targets": [target], "labels": {"node": node, "service": NODE_EXPORTER}})
            })
            .collect();
        json!([{"job_name": HOST_METRICS_JOB, "static_configs": targets}])
    }

    /// The built-in `cluster` group, then `obs_alert_groups`.
    pub fn rule_groups(&self) -> Vec<Value> {
        let rule = |alert: &str, expr: &str, wait: &str, summary: &str| {
            json!({
                "alert": alert,
                "expr": expr,
                "for": wait,
                "labels": {"severity": "warning"},
                "annotations": {"summary": summary},
            })
        };
        // A node near the line crosses it back and forth: one alert for
        // the spell, not one for each dip.
        let mut memory_low = rule(
            "NodeMemoryLow",
            "node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes < 0.1",
            "10m",
            "{{ $labels.node }} ({{ $labels.instance }}) has less than 10% memory available",
        );
        memory_low["keep_firing_for"] = json!(NODE_MEMORY_KEEP);
        let cluster = json!({
            "name": "cluster",
            "rules": [
                rule("TargetDown", "up == 0", "5m",
                    "{{ $labels.job }} target {{ $labels.instance }} is down"),
                rule("NodeNotReady",
                    "kube_node_status_condition{condition=\"Ready\",status=\"true\"} == 0", "5m",
                    "node {{ $labels.node }} is not ready"),
                rule("NodeDiskFilling",
                    "node_filesystem_avail_bytes{fstype!~\"tmpfs|overlay|squashfs\"} \
                     / node_filesystem_size_bytes < 0.1", "10m",
                    "{{ $labels.mountpoint }} on {{ $labels.instance }} has less than 10% free"),
                memory_low,
                rule("VolumeFilling",
                    "kubelet_volume_stats_available_bytes / kubelet_volume_stats_capacity_bytes < 0.1",
                    "10m",
                    "volume {{ $labels.namespace }}/{{ $labels.persistentvolumeclaim }} has less than 10% free"),
                // The stores' own volumes, well before VictoriaMetrics goes
                // read-only (#212): it then drops every scrape, these
                // alerts' own data too, so they can't fire after that.
                rule("MetricsVolumeFilling",
                    &format!("{} > {METRICS_FULL_ALERT}", volume_use(METRICS_CLAIM)), "15m",
                    &format!("{NAMESPACE}/{METRICS_CLAIM} is {{{{ $value | humanizePercentage }}}} full: \
                     VictoriaMetrics goes read-only when it fills and holds up to obs_metrics_retention \
                     and a month more, so raise obs_metrics_size or lower obs_metrics_retention")),
                rule("MetricsVolumeFullSoon",
                    &format!("predict_linear({}[1d], 3 * 86400) < {METRICS_MIN_FREE}",
                        volume_stat("available", METRICS_CLAIM)), "1h",
                    &format!("{NAMESPACE}/{METRICS_CLAIM} fills up within 3 days at the last day's pace, \
                     and VictoriaMetrics goes read-only then: raise obs_metrics_size or lower \
                     obs_metrics_retention")),
                rule("LogsVolumeFilling",
                    &format!("{} > {LOGS_FULL}", volume_use(LOGS_CLAIM)), "15m",
                    &format!("{NAMESPACE}/{LOGS_CLAIM} is {{{{ $value | humanizePercentage }}}} full, past \
                     the {LOGS_TRIM_PERCENT}% where VictoriaLogs drops old logs: raise obs_logs_size or \
                     lower obs_logs_retention")),
                rule("PodCrashLooping",
                    "increase(kube_pod_container_status_restarts_total[15m]) > 3", "0m",
                    "{{ $labels.namespace }}/{{ $labels.pod }} ({{ $labels.container }}) keeps restarting"),
                rule("PodNotRunning",
                    "sum by (namespace, pod) (kube_pod_status_phase{phase=~\"Pending|Unknown|Failed\"}) > 0",
                    "15m",
                    "{{ $labels.namespace }}/{{ $labels.pod }} has not been running for 15 minutes"),
                rule("DeploymentUnavailable",
                    "kube_deployment_status_replicas_available < kube_deployment_spec_replicas", "15m",
                    "{{ $labels.namespace }}/{{ $labels.deployment }} is missing replicas"),
                // The hourly etcd snapshots stopped landing in the bucket
                // outside the cluster (#103); the autoscaler says when the
                // newest was taken.
                rule("EtcdSnapshotStale",
                    "time() - max(uz_etcd_snapshot_newest_timestamp_seconds) > 7200", "10m",
                    "the newest etcd snapshot in the bucket is over 2 hours old: \
                     `uz kube snapshot` lists them"),
                // The password vault's, the same way (#262): its `backup`
                // container says when the newest was made. A cluster
                // without the vault never fires it.
                rule("VaultBackupStale",
                    &format!("time() - max({}) > 7200", crate::kube::vault::NEWEST_METRIC), "10m",
                    "the newest backup of the password vault is over 2 hours old: \
                     `uz kube vault` lists them"),
                // The console's and IAM's databases, the same way: each one's
                // container says when its newest was made.
                rule("DatabaseBackupStale",
                    &format!("time() - max by (database) ({}) > 7200", crate::kube::database::NEWEST_METRIC), "10m",
                    "the newest backup of {{ $labels.database }} is over 2 hours old: \
                     `uz kube database` lists them"),
                // The recovery kit is written every day, changed or not
                // (#156). A cluster without one never fires it.
                rule("RecoveryKitStale",
                    &format!("time() - max({}) > 129600", crate::kube::kit::NEWEST_METRIC), "10m",
                    "no recovery kit was written for a day and a half: kubectl -n uz-autoscaler \
                     logs ds/uz-autoscaler"),
                // What copies the vault's items into Secrets (#265).
                rule("VaultSyncStale",
                    &format!("time() - max({}) > 1800", crate::kube::roles::vault_sync::LAST_METRIC), "10m",
                    "vault-sync hasn't compared the vault and the Secrets for half an hour: \
                     a password changed in the vault doesn't reach its pods; kubectl -n \
                     vault-sync logs deployment/vault-sync"),
                rule("VaultSyncProblem",
                    &format!("max({}) > 0", crate::kube::roles::vault_sync::PROBLEMS_METRIC), "15m",
                    "vault-sync left {{ $value }} of the vault's items or their Secrets alone: \
                     kubectl -n vault-sync logs deployment/vault-sync says which and why"),
            ],
        });
        std::iter::once(cluster)
            .chain(self.alert_groups.iter().cloned())
            .collect()
    }
}

/// A kubelet's `kubelet_volume_stats_<stat>_bytes` of an `obs` claim.
fn volume_stat(stat: &str, claim: &str) -> String {
    format!(
        "kubelet_volume_stats_{stat}_bytes{{namespace=\"{NAMESPACE}\",persistentvolumeclaim=\"{claim}\"}}"
    )
}

/// How full an `obs` claim is, from 0 to 1.
fn volume_use(claim: &str) -> String {
    format!(
        "{} / {}",
        volume_stat("used", claim),
        volume_stat("capacity", claim)
    )
}

/// How long `NodeMemoryLow` stays after memory is back above the line.
const NODE_MEMORY_KEEP: &str = "30m";

/// How long `RuntimeDetection` stays after its last event: a debugging
/// session's shells and binaries are one alert, not one a minute.
const RUNTIME_KEEP: &str = "1h";

/// gVisor's Sentry attaching to its own stub processes as each sandbox
/// starts, which is how its systrap platform runs the pod's programs:
/// thousands of events a day that aren't an alert. They stay in
/// VictoriaLogs, as Falco still reports them. The Sentry runs as `exe` (it
/// starts itself again through `/proc/self/exe`), under containerd's shim.
/// A pod on runc can fake all of that but not the last condition: Falco
/// knows its namespace, and knows none for a sandbox's own processes.
const GVISOR_PTRACE: &str = "falco.rule:=\"PTRACE attached to process\" \
    falco.proc.name:=exe \
    falco.proc.exepath:~\"^/usr/local/lib/uzcode/gvisor/[^/]+/gvisor-bin/gvisor_sentry$\" \
    falco.proc.pname:=\"containerd-shim\" \
    falco.k8s.ns.name:=\"\"";

/// `vmalert-logs`' group: `RuntimeDetection` for every Falco rule that
/// matched on a node in the last minute (its heartbeat and
/// [`GVISOR_PTRACE`] aside), one alert per node, rule, priority, namespace and pod, which are its labels. It
/// fires on the next evaluation after the event and goes once
/// [`RUNTIME_KEEP`] passes without another.
pub fn runtime_rules() -> Value {
    let expr = format!(
        "journal.identifier:=falco falco.rule:* -falco.rule:=\"{FALCO_HEARTBEAT}\" \
         -({GVISOR_PTRACE}) \
         | stats by (host, falco.rule, falco.priority, falco.k8s.ns.name, falco.k8s.pod.name) \
         count() as events \
         | rename falco.rule as rule, falco.priority as priority, \
         falco.k8s.ns.name as namespace, falco.k8s.pod.name as pod"
    );
    json!({
        "name": "runtime",
        "type": "vlogs",
        "interval": "1m",
        "rules": [{
            "alert": "RuntimeDetection",
            "expr": expr,
            "keep_firing_for": RUNTIME_KEEP,
            "labels": {"severity": "warning"},
            "annotations": {
                "summary": "Falco on {{ $labels.host }}: {{ $labels.rule }}\
                    {{ if $labels.pod }} in {{ $labels.namespace }}/{{ $labels.pod }}{{ end }} \
                    ({{ $value }} times in a minute)",
                "description": "uz kube logs --since 15m 'journal.identifier:=falco' \
                    'falco.rule:=\"{{ $labels.rule }}\"' --json shows what ran",
            },
        }],
    })
}

/// `vmalert-logs`' group for kube-bench (#32): `KubeBenchRegression` for
/// every check whose latest result on a node, in the last
/// [`BENCH_WINDOW`], is a failure where it passed in a run before (the
/// daemon says so with `bench.regressed`), one alert per node and check.
/// It fires until a run finds the check passing again, and goes on the
/// next evaluation after that run.
pub fn bench_rules() -> Value {
    let expr = format!(
        "_time:{BENCH_WINDOW} journal.identifier:=kube-bench bench.id:* \
         | stats by (host, bench.id) row_max(_time, bench.regressed, bench.text) as latest \
         | unpack_json from latest | filter bench.regressed:=true \
         | stats by (host, bench.id, bench.text) count() as regressed \
         | rename bench.id as check, bench.text as text"
    );
    json!({
        "name": "kube-bench",
        "type": "vlogs",
        "interval": "5m",
        "rules": [{
            "alert": "KubeBenchRegression",
            "expr": expr,
            "labels": {"severity": "warning"},
            "annotations": {
                "summary": "kube-bench on {{ $labels.host }}: {{ $labels.check }} fails, \
                    and passed there before: {{ $labels.text }}",
                "description": "uz kube logs --since 7h 'journal.identifier:=kube-bench' \
                    'bench.id:={{ $labels.check }}' --json shows what it found and what to do",
            },
        }],
    })
}

/// What IAM's server logs for every change made through `uz-iam iam` on
/// its database, the bootstrap and break-glass way (#207): `WARN audit:
/// break-glass who=... what=...` (`lib/iam/src/server/break_glass.rs`).
const BREAK_GLASS_LINE: &str = "audit: break-glass";

/// How far back `BreakGlass` looks: wider than its interval, so a line
/// the collector brings in late still fires it.
const BREAK_GLASS_WINDOW: &str = "5m";

/// `vmalert-logs`' group for IAM (ADR-0004, #207): `BreakGlass` for every
/// change made on IAM's database through `kubectl exec`, which should be
/// rare: one alert, however many servers logged them (each logs its
/// own share, and the line names who ran it where). It fires on the next
/// evaluation after the line comes in and goes once [`BREAK_GLASS_WINDOW`]
/// passes without another; a cluster with no IAM never fires it. A bare
/// `stats count()` gives a row of 0 when nothing matched, which fired it
/// for good, so rows of 0 are left out.
pub fn break_glass_rules() -> Value {
    let expr = format!(
        "_time:{BREAK_GLASS_WINDOW} kubernetes.pod_namespace:={} \"{BREAK_GLASS_LINE}\" \
         | stats count() as changes | filter changes:>0",
        super::iam::NAMESPACE
    );
    json!({
        "name": "iam",
        "type": "vlogs",
        "interval": "1m",
        "rules": [{
            "alert": "BreakGlass",
            "expr": expr,
            "labels": {"severity": "warning"},
            "annotations": {
                "summary": "IAM changed on its database, the break-glass way \
                    (changes in the last 5 minutes: {{ $value }})",
                "description": "uz kube logs --since 1h 'kubernetes.pod_namespace:=iam' \
                    '\"audit: break-glass\"' shows who changed what; uz iam show EMAIL \
                    lists it for the account",
            },
        }],
    })
}

/// How far back `K3sExited` looks: wider than its interval, so a line a
/// node sends late (its k3s was down, and VictoriaLogs' address with it)
/// still fires it.
const K3S_EXIT_WINDOW: &str = "10m";

/// `vmalert-logs`' group for k3s (#253): `K3sExited` for every node whose
/// k3s (or k3s-agent) exited on its own, as systemd says in the journal
/// every node sends (`Main process exited`, which systemd writes only for
/// an exit that isn't clean: a stop or a restart doesn't fire it). One
/// alert per node and exit status; it goes once [`K3S_EXIT_WINDOW`] passes
/// without another.
pub fn k3s_rules() -> Value {
    let expr = format!(
        "_time:{K3S_EXIT_WINDOW} journal.identifier:=systemd \
         systemd.unit:~\"^k3s(-agent)?[.]service$\" \"Main process exited\" \
         | stats by (host, systemd.unit, systemd.exit_code, systemd.exit_status) count() as exits \
         | filter exits:>0 \
         | rename systemd.unit as unit, systemd.exit_code as code, systemd.exit_status as status"
    );
    json!({
        "name": "k3s",
        "type": "vlogs",
        "interval": "1m",
        "rules": [{
            "alert": "K3sExited",
            "expr": expr,
            "labels": {"severity": "warning"},
            "annotations": {
                "summary": "{{ $labels.unit }} on {{ $labels.host }} exited \
                    ({{ $labels.code }}, status {{ $labels.status }}), \
                    {{ $value }} times in the last 10 minutes",
                "description": "uz kube logs --since 1h 'host:={{ $labels.host }}' \
                    'journal.identifier:=k3s' shows what k3s said before it went",
            },
        }],
    })
}

/// `vmalert-logs`' group for the mesh (#276): `MeshCertificateEnding` for
/// every gate and caller whose last line on the certificate it serves
/// ([`mesh::SERVES`]) gives it less than a day. cert-manager renews one
/// more than two days before it ends, so by then the renewal, or the Envoy
/// taking it, has failed for a day. It goes with the first line on a new
/// one, or [`mesh::SERVES_WINDOW`] after the pod's last.
pub fn mesh_rules() -> Value {
    let expr = format!(
        "_time:{} kubernetes.container_name:in({}, {}) \"{} ends\" \
         | extract \"ends=<ends> days=<days> serial=\" from _msg \
         | stats by (kubernetes.pod_namespace, kubernetes.pod_name, kubernetes.container_name) \
         row_max(_time, ends, days) as latest \
         | unpack_json from latest | filter days:=0 \
         | stats by (kubernetes.pod_namespace, kubernetes.pod_name, kubernetes.container_name, ends) \
         count() as ending \
         | rename kubernetes.pod_namespace as namespace, kubernetes.pod_name as pod, \
         kubernetes.container_name as container",
        mesh::SERVES_WINDOW,
        mesh::GATE_CONTAINER,
        mesh::CALLER_CONTAINER,
        mesh::SERVES,
    );
    json!({
        "name": "mesh",
        "type": "vlogs",
        "interval": "5m",
        "rules": [{
            "alert": "MeshCertificateEnding",
            "expr": expr,
            "labels": {"severity": "warning"},
            "annotations": {
                "summary": "{{ $labels.namespace }}/{{ $labels.pod }}'s {{ $labels.container }} \
                    serves a certificate that ends {{ $labels.ends }}: nobody gets through it after that",
                "description": "uz kube sync -t mesh says whether its Secret has a newer one. If it \
                    does, the Envoy isn't taking it, and deleting the pod does; if not, \
                    cert-manager isn't renewing it",
            },
        }],
    })
}

/// VictoriaMetrics' caller gate: its dashboards sidecar reaches RustFS's
/// S3 API on 127.0.0.1:9000, by VictoriaMetrics' certificate (#191).
pub fn dashboards_caller() -> mesh::Caller<'static> {
    mesh::Caller {
        namespace: NAMESPACE,
        name: METRICS,
        callees: vec![mesh::Callee {
            namespace: rustfs::NAMESPACE,
            name: rustfs::NAME,
            local_port: rustfs::PORT,
        }],
    }
}

/// Alertmanager's caller gate: it mails through Stalwart's submissions on
/// its own pod's 127.0.0.1:465, by its certificate (#213), as the contact
/// form does (#191).
pub fn alerts_caller() -> mesh::Caller<'static> {
    mesh::Caller {
        namespace: NAMESPACE,
        name: ALERTMANAGER,
        callees: vec![mesh::Callee {
            namespace: mail::NAMESPACE,
            name: mail::NAME,
            local_port: mail::SUBMISSIONS_PORT,
        }],
    }
}

/// rclone copying the dashboards bucket to where vmui reads them, every
/// minute. vmui reads the folder on every request, so no restart is needed.
/// A shell as PID 1 ignores SIGTERM, so it says how to stop, and waits for
/// its sleep where the trap can run: otherwise the pod takes its whole
/// grace period to go, and vmsingle's volume moves (#108) that much later.
fn dashboards_sidecar() -> Value {
    let key = |key: &str| json!({"secretKeyRef": {"name": DASHBOARDS_SECRET, "key": key}});
    let env = |name: &str, value: String| json!({"name": format!("RCLONE_CONFIG_RUSTFS_{name}"), "value": value});
    json!({
        "name": "dashboards",
        "image": RCLONE_IMAGE,
        "command": ["/bin/sh", "-c", format!(
            "trap 'exit 0' TERM INT; while true; do rclone sync --log-level NOTICE rustfs:{DASHBOARDS} {DASHBOARDS_PATH}; sleep 60 & wait $!; done"
        )],
        "env": [
            env("TYPE", "s3".into()),
            env("PROVIDER", "Other".into()),
            // The caller gate's end, which takes it to RustFS's gate.
            env("ENDPOINT", format!("http://127.0.0.1:{}", rustfs::PORT)),
            {"name": "RCLONE_CONFIG_RUSTFS_ACCESS_KEY_ID", "valueFrom": key("access-key")},
            {"name": "RCLONE_CONFIG_RUSTFS_SECRET_ACCESS_KEY", "valueFrom": key("secret-key")},
        ],
        "volumeMounts": [{"name": "dashboards", "mountPath": DASHBOARDS_PATH}],
        "securityContext": restricted_container(),
        "resources": {
            "requests": {"cpu": "5m", "memory": "16Mi"},
            "limits": {"memory": "128Mi"},
        },
    })
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>, vars: &Vars, layout: &Layout) -> Result<()> {
    let dir = files_dir(vars, cluster);
    let mut settings = Settings::load(vars, layout, &dir)?;
    settings.edge_hosts = edge_targets(&cluster.nodes);
    settings.context = cluster.context.clone();
    let settings = Arc::new(settings);
    let start = plan.tasks().len();
    let mut files: Vec<(PathBuf, String)> = Vec::new();
    // The collectors' are written when they're installed: whether they
    // stay on the edge is only known then.
    for r in RELEASES.iter().filter(|r| !r.daemon) {
        files.push((values_file(&dir, r), values_text(cluster, &settings, r)?));
    }

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "obs/report",
            "Plan metrics, logs and alerts: volumes, and who hears of alerts",
        )
        .tags(&["obs"])
        .run(move |ctx| async move { report(&ctx, &c, &s).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "obs/namespace",
            "Create the obs and obs-agents namespaces, taking only what their pods need",
        )
        .tags(&["obs"])
        .after(["obs/report"])
        .run(move |ctx| async move {
            let edge = agents_stay_on_edge(&ctx, &c).await?;
            let outcome = apply(&ctx, &c, &namespaces(&c.nodes, edge).to_string()).await?;
            Ok(outcome.and(retire_old_policy(&ctx, &c).await?))
        }),
    );

    plan.add(
        Task::new(
            "obs/repos",
            "Add the VictoriaMetrics and prometheus-community chart repositories to helm",
        )
        .tags(&["obs"])
        .run(move |ctx| async move {
            // One after the other: both write helm's repositories.yaml.
            let mut outcome = Outcome::Ok;
            for (name, url) in [(VM_REPO, VM_REPO_URL), (PROM_REPO, PROM_REPO_URL)] {
                let r = RELEASES
                    .iter()
                    .find(|r| r.chart.starts_with(&format!("{name}/")))
                    .expect("a release from each repository");
                outcome = outcome.and(helm_repo(&ctx, name, url, r.chart, r.version).await?);
            }
            Ok(outcome)
        }),
    );

    plan.add(
        Task::new("obs/files", "Write the chart values")
            .tags(&["obs"])
            .after(["obs/report"])
            .run(move |ctx| async move {
                let mut outcome = Outcome::Ok;
                for (path, content) in &files {
                    outcome =
                        outcome.and(copy::content(&ctx, content, path, Some(0o644), false).await?);
                }
                ctx.log(&dir.join("obs-*-values.yaml").display().to_string());
                Ok(outcome)
            }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "obs/volumes",
            "Claim the Hetzner Volumes for metrics and logs",
        )
        .tags(&["obs"])
        .after([
            "obs/namespace",
            // The volumes need the driver and the storage class.
            "hcloud_csi/storage-classes",
        ])
        .run(move |ctx| async move { volumes(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "obs/dashboards",
            "Upload the vmui dashboards to RustFS, with a read-only key for VictoriaMetrics",
        )
        .tags(&["obs"])
        // The caller gate's certificate comes from the mesh's CA.
        .after(["obs/namespace", "rustfs/verify", "mesh/ca"])
        .when(
            settings.rustfs,
            "rustfs_host is not set, so vmui has no dashboards of yours",
        )
        .run(move |ctx| async move { dashboards(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "obs/alert-account",
            "Keep the mail account alerts go out from on Stalwart, its password in obs/alertmanager-smtp",
        )
        .tags(&["obs"])
        // Alertmanager's caller gate's certificate comes from the mesh's
        // CA; the account from Stalwart.
        .after(["obs/namespace", "mesh/ca", "mail/verify"])
        .when(settings.mails(), NO_MAIL)
        .run(move |ctx| async move { alert_account(&ctx, &c, &s).await }),
    );

    let base = files_dir(vars, cluster);
    for r in RELEASES {
        let mut after = vec!["obs/namespace", "obs/repos", "obs/files"];
        match r.name {
            // Its sidecar reads the dashboards with that key.
            METRICS => after.extend(["obs/volumes", "obs/dashboards"]),
            LOGS => after.push("obs/volumes"),
            // Its datasource has to answer before it starts evaluating,
            // and where it sends alerts be there.
            "vmalert" => after.extend(["obs/metrics", "obs/alertmanager"]),
            LOG_ALERTS => after.extend(["obs/logs", "obs/metrics", "obs/alertmanager"]),
            // Nowhere to send logs before VictoriaLogs is there.
            COLLECTOR => after.push("obs/logs"),
            ALERTMANAGER => after.push("obs/alert-account"),
            _ => {}
        }
        let (c, s, vf) = (cluster.clone(), settings.clone(), values_file(&base, r));
        let release = r.clone();
        plan.add(
            Task::new(format!("obs/{}", r.step), r.title)
                .tags(&["obs"])
                .after(after)
                .when(r.name != ALERTMANAGER || settings.mails(), NO_MAIL)
                .run(move |ctx| async move { install(&ctx, &c, &s, &release, &vf).await }),
        );
    }

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "obs/verify",
            "Check metrics and logs come in and stay on their Hetzner Volumes",
        )
        .tags(&["obs"])
        .after(RELEASES.iter().map(|r| format!("obs/{}", r.step)))
        .run(move |ctx| async move { verify(&ctx, &c, &s).await }),
    );

    plan.gate(
        start,
        settings.enabled,
        &unset(cluster, "obs_enabled", "true"),
    );
    Ok(())
}

/// Why Alertmanager and its account aren't there.
const NO_MAIL: &str = "obs_alert_mail or mail_host is not set, so no alert is mailed";

/// Alertmanager's caller gate's certificate and files, and the mail
/// account it sends from: made on Stalwart with a random password the
/// first time, which obs/alertmanager-smtp keeps from then on. Without
/// that Secret, the account gets a new password and the Secret has it.
async fn alert_account(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    use crate::mail::manage::{Kept, keep_account};
    if ctx.check() && ctx.deps_changed() {
        return Ok(Outcome::Skipped(
            "checked once Stalwart is installed".into(),
        ));
    }
    let objects = json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": alerts_caller().objects(),
    });
    let mut outcome = apply(ctx, cluster, &objects.to_string()).await?;
    let from = &s.alert_mail_from;
    let kept = super::console::secret_field(cluster, NAMESPACE, ALERT_MAIL_SECRET, "password")
        .await
        .filter(|p| !p.is_empty());
    if ctx.check() {
        let there = keep_account(&cluster.context, from, None, false, "").await? == Kept::There;
        return Ok(if there && kept.is_some() {
            outcome
        } else {
            Outcome::Changed
        });
    }
    let reset = kept.is_none();
    let password = match kept {
        Some(p) => p,
        None => password::generate(
            32,
            Charset {
                letters: true,
                digits: true,
                symbols: false,
            },
        )?,
    };
    let done = keep_account(
        &cluster.context,
        from,
        Some(&password),
        reset,
        &format!("{}'s alerts (obs)", cluster.context),
    )
    .await?;
    if reset {
        let secret = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": ALERT_MAIL_SECRET, "namespace": NAMESPACE},
            "stringData": {"password": password},
        });
        // `create` or `replace`, never `apply`, which would keep a copy of
        // the password in the last-applied annotation.
        let found = kubectl(ctx, cluster)
            .args([
                "-n",
                NAMESPACE,
                "get",
                "secret",
                ALERT_MAIL_SECRET,
                "-o",
                "name",
            ])
            .any_code()
            .read_only()
            .output()
            .await?;
        let verb = if found.success() { "replace" } else { "create" };
        kubectl(ctx, cluster)
            .args([verb, "-f", "-"])
            .stdin(secret.to_string())
            .output()
            .await?;
        outcome = Outcome::Changed;
    }
    match done {
        Kept::There => {}
        Kept::Made => ctx.log(&format!("made {from} on Stalwart; alerts go out from it")),
        Kept::Reset => ctx.log(&format!(
            "{from} has a new password, kept in {NAMESPACE}/{ALERT_MAIL_SECRET}"
        )),
    }
    if done != Kept::There {
        outcome = Outcome::Changed;
    }
    Ok(outcome)
}

/// The labels of a release's pods: the charts put the release's name on
/// them.
fn release_labels(name: &str) -> Value {
    json!({"app.kubernetes.io/instance": name})
}

/// The labels of VictoriaMetrics' pods, which scrape.
pub fn metrics_labels() -> Value {
    release_labels(METRICS)
}

/// The NetworkPolicies of both namespaces (#24): nothing comes in but
/// what each pod takes. The `obs` pods reach each other (vmalert queries
/// and writes to VictoriaMetrics, which scrapes them all, and
/// vmalert-logs queries VictoriaLogs); vl-collector writes to
/// VictoriaLogs, and so do the nodes' hosts (the edge's logs, #25, and
/// every node's Falco events, #31), there and nowhere else; and the API server's proxy, which is how
/// everything here is read with kubectl, reaches the stores, vmalert and
/// Alertmanager
/// from the controllers (`nodes`). `obs-agents` takes nothing:
/// node-exporter is on the host's network, where no policy applies. Nor
/// does one to the ingress nodes' own node metrics (#26), which
/// VictoriaMetrics reaches at their hosts: the host firewall there keeps
/// them to it.
fn policies(nodes: &[Node]) -> Vec<Value> {
    vec![
        netpol::deny(NAMESPACE),
        netpol::allow(
            NAMESPACE,
            "within",
            json!({}),
            Peers::Only(vec![netpol::own_namespace()]),
            &[],
        ),
        netpol::allow(
            NAMESPACE,
            "from-the-collector",
            release_labels(LOGS),
            Peers::Only(vec![netpol::pods_in(
                AGENTS_NAMESPACE,
                release_labels(COLLECTOR),
            )]),
            &[LOGS_PORT],
        ),
        netpol::allow(
            NAMESPACE,
            HOSTS_POLICY,
            release_labels(LOGS),
            Peers::Only(netpol::hosts(nodes)),
            &[LOGS_PORT],
        ),
        netpol::allow(
            NAMESPACE,
            "from-the-control-plane",
            json!({}),
            Peers::Only(netpol::control_plane(nodes)),
            &[METRICS_PORT, LOGS_PORT, ALERTS_PORT, ALERTMANAGER_PORT],
        ),
        netpol::deny(AGENTS_NAMESPACE),
    ]
}

/// The policy letting the nodes' hosts write to VictoriaLogs, and the one
/// it replaced, which let the ingress nodes' alone (#25).
const HOSTS_POLICY: &str = "from-the-hosts";
const OLD_HOSTS_POLICY: &str = "from-the-edge-hosts";

/// Where the collectors (node-exporter, vl-collector) run: the
/// controllers and every node without a zone's taint, but not the
/// workspace and ci zones, which run code nobody vouched for next to them
/// (ADR-0001), and not the ingress zone, whose daemons do their work from
/// the host (#25, #26), but while they don't yet (`edge`). The cluster's
/// admission policy refuses a pod that tolerates every taint, or a zone
/// not its namespace's.
fn collector_tolerations(edge: bool) -> Value {
    let mut tolerations = json!([
        // Whatever keeps new pods off without evicting them: control
        // planes, cordoned nodes.
        {"operator": "Exists", "effect": "NoSchedule"},
        // A hardened controller.
        {"key": "CriticalAddonsOnly", "operator": "Exists"},
        // Every controller's metrics and logs (#151).
        controllers::toleration(),
    ]);
    if edge && let Some(list) = tolerations.as_array_mut() {
        list.push(json!(
            {"key": ZONE_TAINT_KEY, "operator": "Equal", "value": ZONE_INGRESS, "effect": "NoExecute"}
        ));
    }
    tolerations
}

/// `obs`, restricted like every namespace of a hardened cluster, and
/// `obs-agents`, where the collectors may use the host; on the ingress
/// nodes only while a collector still has to run there (`edge`,
/// [`agents_stay_on_edge`]). Both are let onto the controllers (#151): the
/// collectors, kube-state-metrics and vmalert run there too. With their
/// [`policies`].
fn namespaces(nodes: &[Node], edge: bool) -> Value {
    let mut labels = json!({
        "pod-security.kubernetes.io/enforce": "privileged",
        controllers::NAMESPACE_LABEL: "true",
    });
    if edge {
        labels[ZONE_TAINT_KEY] = json!(ZONE_INGRESS);
    }
    let mut list = json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": NAMESPACE, "labels": {controllers::NAMESPACE_LABEL: "true"}},
            },
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": AGENTS_NAMESPACE, "labels": labels},
            },
            super::tokens::no_token_account(NAMESPACE),
            super::tokens::no_token_account(AGENTS_NAMESPACE),
        ],
    });
    if let Some(items) = list["items"].as_array_mut() {
        items.extend(policies(nodes));
    }
    list
}

/// Delete [`OLD_HOSTS_POLICY`], once [`HOSTS_POLICY`] lets every node in.
async fn retire_old_policy(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let found = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "networkpolicy", OLD_HOSTS_POLICY])
        .args(["--ignore-not-found", "-o", "name"])
        .read_only()
        .output()
        .await?;
    if found.stdout.trim().is_empty() {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "delete", "networkpolicy", OLD_HOSTS_POLICY])
        .run_step()
        .await
}

/// The values file of `release`, as written.
fn values_text(cluster: &Cluster, s: &Settings, release: &Release) -> Result<String> {
    Ok(format!(
        "# Written by `uz kube sync -t obs` for context {}.\n\
         # It is rewritten on every run: change the variables, not this file.\n{}",
        cluster.context,
        serde_yaml::to_string(&s.values(release))?
    ))
}

fn values_file(dir: &Path, release: &Release) -> PathBuf {
    dir.join(format!("obs-{}-values.yaml", release.name))
}

async fn report(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let p = &s.placement;
    let at = |loc: &Option<String>| loc.as_deref().unwrap_or("?").to_string();
    ctx.note(&format!(
        "metrics: {} in {} ({}), kept {} and up to a month more (VictoriaMetrics drops whole \
         months): size the two to each other",
        s.metrics_size,
        at(&p.metrics),
        p.metrics_class,
        s.metrics_retention
    ));
    ctx.note(&format!(
        "logs: {} in {} ({}), kept {}",
        s.logs_size,
        at(&p.logs),
        p.logs_class,
        s.logs_retention
    ));
    if p.metrics.is_some() && p.metrics == p.logs {
        ctx.note(&format!(
            "warning: metrics and logs are both in {}, as obs_logs_location asks: losing \
             that location loses both",
            at(&p.metrics)
        ));
    }
    ctx.note(&alerts_go(s));
    let mut problems = p.problems.clone();
    if s.alert_mail.is_some() && s.mail_host.is_none() {
        problems.push(
            "obs_alert_mail mails through the cluster's Stalwart, and mail_host is not set: \
             set it (the mail role), or send the alerts to obs_alert_webhook instead"
                .into(),
        );
    }
    for (store, loc) in [("metrics", &p.metrics), ("logs", &p.logs)] {
        let Some(loc) = loc else { continue };
        match p.workers[loc].as_slice() {
            [only] => ctx.note(&format!(
                "warning: {only} is the only worker in {loc}: if it goes down, {store} wait \
                 for it, since the volume never leaves {loc}"
            )),
            workers => ctx.note(&format!(
                "{store} run on the workers in {loc}: {}",
                workers.join(", ")
            )),
        }
    }

    // A claim's class, and so its location, can't change.
    for (claim, class, var) in [
        (METRICS_CLAIM, &p.metrics_class, "obs_metrics_location"),
        (LOGS_CLAIM, &p.logs_class, "obs_logs_location"),
    ] {
        if let Some(old) = cluster
            .claims
            .iter()
            .find(|c| c.namespace == NAMESPACE && c.name == claim)
            && &old.class != class
        {
            problems.push(format!(
                "{NAMESPACE}/{claim} is in {}, not {class}, and a volume can't move: set \
                 {var} to its location, or delete the claim (and its data) to start over",
                old.class
            ));
        }
    }

    if problems.is_empty() {
        return Ok(Outcome::Ok);
    }
    bail!("fix these first:\n- {}", problems.join("\n- "))
}

/// Where firing alerts go, in a line: a warning when nowhere.
fn alerts_go(s: &Settings) -> String {
    let mut to = Vec::new();
    if s.mails() {
        to.push(format!(
            "mailed to {} from {} through {}",
            s.alert_mail.as_deref().unwrap_or_default(),
            s.alert_mail_from,
            s.mail_host.as_deref().unwrap_or_default()
        ));
    }
    if let Some(url) = &s.webhook {
        to.push(format!("sent to {url}/api/v2/alerts"));
    }
    if to.is_empty() {
        return format!("warning: {}", NOWHERE);
    }
    format!("firing alerts are {}", to.join(", and "))
}

/// What `obs/report` warns of and `obs/verify` fails on.
const NOWHERE: &str = "firing alerts go nowhere, so nobody hears of them (a volume filling up, \
                       Falco's detections, ...): set obs_alert_mail to who gets them by mail, \
                       or obs_alert_webhook";

async fn volumes(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    // A claim can't shrink: one bigger than asked for keeps its size.
    let mut sizes = Vec::new();
    for (claim, wanted, var) in [
        (METRICS_CLAIM, &s.metrics_size, "obs_metrics_size"),
        (LOGS_CLAIM, &s.logs_size, "obs_logs_size"),
    ] {
        let out = kubectl(ctx, cluster)
            .args(["-n", NAMESPACE, "get", "pvc", claim])
            .args(["-o", "jsonpath={.spec.resources.requests.storage}"])
            .any_code()
            .read_only()
            .output()
            .await?;
        let current = out.stdout.trim().to_string();
        if out.success() && bytes(&current) > bytes(wanted) {
            ctx.note(&format!(
                "{claim} keeps its {current}: a volume grows, never shrinks, so {var}={wanted} \
                 only applies to a new one"
            ));
            sizes.push(current);
        } else {
            sizes.push(wanted.clone());
        }
    }
    apply(ctx, cluster, &s.claims(&sizes[0], &sizes[1]).to_string()).await
}

/// The vmui dashboard format, to catch a broken file before vmui does: one
/// file it can't read hides all of them. As vmui, it ignores unknown fields.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct Dashboard {
    title: Option<String>,
    filename: Option<String>,
    rows: Option<Vec<Row>>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct Row {
    title: Option<String>,
    panels: Option<Vec<Panel>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct Panel {
    title: Option<String>,
    description: Option<String>,
    unit: Option<String>,
    expr: Option<Vec<String>>,
    alias: Option<Vec<String>>,
    show_legend: Option<bool>,
    width: Option<i64>,
}

/// Why vmui would not show `body`, if it wouldn't.
fn check_dashboard(body: &str) -> Result<()> {
    let d: Dashboard = serde_json::from_str(body)?;
    let rows = d.rows.unwrap_or_default();
    if rows.is_empty() {
        bail!("it has no rows, so vmui leaves it out");
    }
    for (i, row) in rows.iter().enumerate() {
        for (j, panel) in row.panels.iter().flatten().enumerate() {
            let at = format!("row {}, panel {}", i + 1, j + 1);
            if panel.expr.as_ref().is_none_or(|e| e.is_empty()) {
                bail!("{at} has no expr");
            }
            if let Some(w) = panel.width
                && !(1..=12).contains(&w)
            {
                bail!("{at} is {w} wide; a row is 12");
            }
        }
    }
    Ok(())
}

/// The built-in dashboards, then the `.json` files in `dir`, which replace
/// one of the same name, all checked.
fn dashboard_files(dir: &Path) -> Result<BTreeMap<String, String>> {
    let mut files: BTreeMap<String, String> = BUILT_IN
        .iter()
        .map(|(name, body)| (name.to_string(), body.to_string()))
        .collect();
    if dir.is_dir() {
        for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
            let path = entry?.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if path.extension().is_some_and(|e| e == "json") && path.is_file() {
                let body = std::fs::read_to_string(&path)
                    .with_context(|| format!("reading {}", path.display()))?;
                files.insert(name.to_string(), body);
            }
        }
    }
    for (name, body) in &files {
        check_dashboard(body).with_context(|| format!("the dashboard {name}"))?;
    }
    Ok(files)
}

/// Read access to the dashboards bucket, nothing else.
fn read_policy() -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetBucketLocation", "s3:ListBucket"],
                "Resource": [format!("arn:aws:s3:::{DASHBOARDS}")],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": [format!("arn:aws:s3:::{DASHBOARDS}/*")],
            },
        ],
    })
}

async fn dashboards(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let files = dashboard_files(&s.dashboards_dir)?;
    if ctx.check() && ctx.deps_changed() {
        return Ok(Outcome::Skipped("checked once RustFS is installed".into()));
    }
    // The caller gate's certificate and files, before VictoriaMetrics'
    // pod mounts them.
    let objects = json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": dashboards_caller().objects(),
    });
    let mut changed = apply(ctx, cluster, &objects.to_string()).await? == Outcome::Changed;

    // The key VictoriaMetrics reads with, made once: the secret is the
    // source of truth. Read without the run's log, which would show it.
    let found = kubectl(ctx, cluster)
        .args([
            "-n",
            NAMESPACE,
            "get",
            "secret",
            DASHBOARDS_SECRET,
            "-o",
            "name",
        ])
        .any_code()
        .read_only()
        .output()
        .await?;
    let secret_key = if found.success() {
        let secret = kubectl_json(
            &cluster.context,
            &["-n", NAMESPACE, "get", "secret", DASHBOARDS_SECRET],
        )
        .await?;
        fs::secret_field(&secret, "secret-key")?
    } else if ctx.check() {
        // No key yet, so no user that has it: the rest is still checked.
        changed = true;
        String::new()
    } else {
        let key = password::generate(
            40,
            Charset {
                letters: true,
                digits: true,
                symbols: false,
            },
        )?;
        // `create`, not `apply`: apply would keep a copy of the key in the
        // last-applied annotation.
        let secret = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": DASHBOARDS_SECRET, "namespace": NAMESPACE},
            "stringData": {"access-key": DASHBOARDS, "secret-key": key},
        });
        kubectl(ctx, cluster)
            .args(["create", "-f", "-"])
            .stdin(secret.to_string())
            .output()
            .await?;
        changed = true;
        key
    };

    let root = kubectl_json(
        &cluster.context,
        &[
            "-n",
            rustfs::NAMESPACE,
            "get",
            "secret",
            rustfs::ROOT_SECRET,
        ],
    )
    .await
    .context("reading the RustFS root keys; is the rustfs role done?")?;
    let forward = port_forward(
        &cluster.context,
        rustfs::NAMESPACE,
        &format!("svc/{}", rustfs::NAME),
        rustfs::PORT,
    )
    .await?;
    let root = Store::new(
        &forward.url,
        &fs::secret_field(&root, "access-key")?,
        &fs::secret_field(&root, "secret-key")?,
    );

    let has_bucket = root.buckets().await?.iter().any(|(b, _)| b == DASHBOARDS);
    if !has_bucket {
        if !ctx.check() {
            root.make_bucket(DASHBOARDS).await?;
        }
        changed = true;
    }
    if root.policies().await?.get(DASHBOARDS_POLICY).is_none() {
        if !ctx.check() {
            root.add_policy(DASHBOARDS_POLICY, &read_policy()).await?;
        }
        changed = true;
    }
    // The user is right when its key reads the bucket under our policy.
    let users = root.users().await?;
    let attached = users[DASHBOARDS]["policyName"].as_str() == Some(DASHBOARDS_POLICY);
    let reader = Store::new(&forward.url, DASHBOARDS, &secret_key);
    if !attached || reader.list(DASHBOARDS, "", true).await.is_err() {
        if !ctx.check() {
            root.add_user(DASHBOARDS, &secret_key).await?;
            root.set_user_policy(DASHBOARDS, DASHBOARDS_POLICY).await?;
        }
        changed = true;
    }

    // Only what changed. Nothing is deleted, so `uz fs cp` adds more.
    let stored: Vec<String> = if has_bucket {
        root.list(DASHBOARDS, "", true)
            .await?
            .objects
            .into_iter()
            .map(|o| o.key)
            .collect()
    } else {
        Vec::new()
    };
    let mut uploaded = Vec::new();
    for (name, body) in &files {
        let same = if stored.contains(name) {
            let mut current = Vec::new();
            root.get(DASHBOARDS, name, &mut current).await?;
            current == body.as_bytes()
        } else {
            false
        };
        if !same {
            if !ctx.check() {
                root.put(DASHBOARDS, name, body.clone().into_bytes())
                    .await?;
            }
            uploaded.push(name.as_str());
        }
    }
    if !uploaded.is_empty() {
        ctx.log(&format!("uploading {}", uploaded.join(", ")));
        changed = true;
    }
    ctx.log(&format!(
        "in the {DASHBOARDS} bucket: {} (the built-in ones and {}/*.json)",
        files.keys().cloned().collect::<Vec<_>>().join(", "),
        s.dashboards_dir.display()
    ));
    Ok(Outcome::changed(changed))
}

async fn install(
    ctx: &Ctx,
    cluster: &Cluster,
    s: &Settings,
    release: &Release,
    values_file: &Path,
) -> Result<Outcome> {
    let mut outcome = Outcome::Ok;
    let mut s = s.clone();
    if release.daemon {
        // Never back onto the edge once off it: only while obs-agents
        // still may run there.
        let open = agents_on_edge(ctx, cluster).await?;
        let waiting = match release.name {
            NODE_EXPORTER => edge_not_scraped(ctx, cluster).await?,
            _ => edge_not_shipping(ctx, cluster).await?,
        };
        if open && !waiting.is_empty() {
            let what = match release.name {
                NODE_EXPORTER => "is seen serving their metrics to VictoriaMetrics",
                _ => "is seen sending their logs (in the last 15 minutes)",
            };
            ctx.note(&format!(
                "{} stays on {} until the daemon there {what}: the next sync takes it off",
                release.name,
                waiting.join(", ")
            ));
            match release.name {
                NODE_EXPORTER => s.node_exporter_on_edge = true,
                _ => s.collector_on_edge = true,
            }
        }
        let text = values_text(cluster, &s, release)?;
        outcome = copy::content(ctx, &text, values_file, Some(0o644), false).await?;
    }
    let values = s.values(release);
    let namespace = release.namespace();
    if namespace != NAMESPACE {
        outcome = outcome.and(moved(ctx, cluster, release).await?);
    }
    let list = helm(ctx, cluster)
        .args(["list", "-n", namespace, "--filter"])
        .arg(format!("^{}$", release.name))
        .args(["-o", "json"])
        .read_only()
        .output()
        .await?;
    let releases: Vec<Value> = serde_json::from_str(&list.stdout)?;
    let deployed = releases.first().is_some_and(|r| {
        r["status"] == "deployed"
            && r["chart"] == format!("{}-{}", release.chart_name(), release.version)
    });
    if deployed {
        let got = helm(ctx, cluster)
            .args(["get", "values", release.name, "-n", namespace, "-o", "json"])
            .read_only()
            .output()
            .await?;
        let got: Value = serde_json::from_str(&got.stdout)?;
        if got == values {
            return Ok(outcome);
        }
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let installed = helm(ctx, cluster)
        .args(["upgrade", "--install", release.name, release.chart])
        .args(["-n", namespace, "--version", release.version])
        .arg("-f")
        .arg(values_file.display().to_string())
        // The first start of a store attaches a new volume.
        .args(["--wait", "--timeout", "10m"])
        .output()
        .await;
    if let Err(err) = installed {
        bail!("{err:#}\n\n{}", logs(ctx, cluster, release).await);
    }
    Ok(Outcome::Changed)
}

/// What finds the ingress nodes' own lines in VictoriaLogs: the hosts the
/// daemon sent from in the last 15 minutes.
const SHIPPING_QUERY: &str =
    "/select/logsql/query?query=_time%3A15m%20collector%3A%3Duzcoded%20%7C%20uniq%20by%20(host)";

/// The ingress nodes whose daemon isn't seen sending their logs (#25):
/// every one of them when VictoriaLogs can't be asked.
async fn edge_not_shipping(ctx: &Ctx, cluster: &Cluster) -> Result<Vec<String>> {
    let edge: Vec<String> = cluster
        .nodes
        .iter()
        .filter(|n| n.ingress())
        .map(|n| n.name.clone())
        .collect();
    if edge.is_empty() {
        return Ok(edge);
    }
    let out = kubectl(ctx, cluster)
        .args(["get", "--raw", &proxy(LOGS, LOGS_PORT, SHIPPING_QUERY)])
        .any_code()
        .read_only()
        .output()
        .await?;
    let shipping = if out.success() {
        shipping_hosts(&out.stdout)
    } else {
        Default::default()
    };
    Ok(edge.into_iter().filter(|n| !shipping.contains(n)).collect())
}

/// The hosts in the answer to [`SHIPPING_QUERY`], one JSON object a line.
fn shipping_hosts(answer: &str) -> std::collections::BTreeSet<String> {
    debug_assert!(SHIPPING_QUERY.contains(HOST_COLLECTOR));
    answer
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| v["host"].as_str().map(str::to_string))
        .collect()
}

/// What finds the nodes whose Falco is alive: the hosts its heartbeat came
/// from in the last 30 minutes (it beats every 15, and when it starts).
const WATCHED_QUERY: &str = "/select/logsql/query?query=_time%3A30m%20journal.identifier%3A%3Dfalco%20falco.rule%3A%3D%22Falco%20internal%3A%20metrics%20snapshot%22%20%7C%20uniq%20by%20(host)";

/// The nodes no heartbeat of Falco came from lately (#31): every one of
/// them when VictoriaLogs can't be asked.
async fn not_watched(ctx: &Ctx, cluster: &Cluster) -> Result<Vec<String>> {
    let out = kubectl(ctx, cluster)
        .args(["get", "--raw", &proxy(LOGS, LOGS_PORT, WATCHED_QUERY)])
        .any_code()
        .read_only()
        .output()
        .await?;
    let watched = if out.success() {
        shipping_hosts(&out.stdout)
    } else {
        Default::default()
    };
    Ok(cluster
        .nodes
        .iter()
        .map(|n| n.name.clone())
        .filter(|n| !watched.contains(n))
        .collect())
}

/// What finds the nodes kube-bench checked lately: the hosts a run's
/// summary came from in the last [`BENCH_WINDOW`].
const BENCHED_QUERY: &str = "/select/logsql/query?query=_time%3A6h30m%20journal.identifier%3A%3Dkube-bench%20bench.summary%3A%3Dtrue%20%7C%20uniq%20by%20(host)";

/// The nodes no kube-bench summary came from lately (#32): every one of
/// them when VictoriaLogs can't be asked.
async fn not_benched(ctx: &Ctx, cluster: &Cluster) -> Result<Vec<String>> {
    let out = kubectl(ctx, cluster)
        .args(["get", "--raw", &proxy(LOGS, LOGS_PORT, BENCHED_QUERY)])
        .any_code()
        .read_only()
        .output()
        .await?;
    let benched = if out.success() {
        shipping_hosts(&out.stdout)
    } else {
        Default::default()
    };
    Ok(cluster
        .nodes
        .iter()
        .map(|n| n.name.clone())
        .filter(|n| !benched.contains(n))
        .collect())
}

/// The ingress nodes and where VictoriaMetrics scrapes their host's node
/// metrics (#26): the first address of each one's pod range, flannel's
/// own, which only the cluster routes to, at [`HOST_METRICS_PORT`]. An
/// ingress node added since is in from the next sync on.
fn edge_targets(nodes: &[Node]) -> Vec<(String, String)> {
    nodes
        .iter()
        .filter(|n| n.ingress())
        .filter_map(|n| {
            let ip: std::net::IpAddr = n.pod_cidrs.first()?.split('/').next()?.parse().ok()?;
            let target = match ip {
                std::net::IpAddr::V4(ip) => format!("{ip}:{HOST_METRICS_PORT}"),
                std::net::IpAddr::V6(ip) => format!("[{ip}]:{HOST_METRICS_PORT}"),
            };
            Some((n.name.clone(), target))
        })
        .collect()
}

/// What finds the ingress nodes VictoriaMetrics scrapes from the host.
const SCRAPED_QUERY: &str =
    "/api/v1/query?query=up%7Bjob%3D%22node-exporter-hosts%22%7D%20%3D%3D%201";

/// The ingress nodes whose host's node metrics VictoriaMetrics doesn't
/// scrape now (#26): every one of them when it can't be asked.
async fn edge_not_scraped(ctx: &Ctx, cluster: &Cluster) -> Result<Vec<String>> {
    let edge: Vec<String> = cluster
        .nodes
        .iter()
        .filter(|n| n.ingress())
        .map(|n| n.name.clone())
        .collect();
    if edge.is_empty() {
        return Ok(edge);
    }
    let out = kubectl(ctx, cluster)
        .args(["get", "--raw", &proxy(METRICS, METRICS_PORT, SCRAPED_QUERY)])
        .any_code()
        .read_only()
        .output()
        .await?;
    let scraped = if out.success() {
        scraped_nodes(&out.stdout)
    } else {
        Default::default()
    };
    Ok(edge.into_iter().filter(|n| !scraped.contains(n)).collect())
}

/// The nodes in the answer to [`SCRAPED_QUERY`].
fn scraped_nodes(answer: &str) -> std::collections::BTreeSet<String> {
    debug_assert!(SCRAPED_QUERY.contains(HOST_METRICS_JOB));
    serde_json::from_str::<Value>(answer)
        .ok()
        .and_then(|v| v["data"]["result"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|r| r["metric"]["node"].as_str().map(str::to_string))
        .collect()
}

/// Whether `obs-agents` may run on the ingress nodes now: labelled for
/// their zone, as a cluster from before #25 and #26 has it. A new one, or
/// one that left them, may not, and doesn't go back.
pub async fn agents_on_edge(ctx: &Ctx, cluster: &Cluster) -> Result<bool> {
    let out = kubectl(ctx, cluster)
        .args(["get", "namespace", AGENTS_NAMESPACE, "-o", "json"])
        .any_code()
        .read_only()
        .output()
        .await?;
    if !out.success() {
        return Ok(false);
    }
    let ns: Value = serde_json::from_str(&out.stdout)?;
    Ok(ns["metadata"]["labels"][ZONE_TAINT_KEY] == ZONE_INGRESS)
}

/// Whether `obs-agents` stays labelled for the ingress zone: while it is,
/// and a collector still runs there because some ingress node's daemon
/// doesn't do its work yet. Once both are done the label goes, and the
/// collectors leave the edge for good.
async fn agents_stay_on_edge(ctx: &Ctx, cluster: &Cluster) -> Result<bool> {
    if !agents_on_edge(ctx, cluster).await? {
        return Ok(false);
    }
    let scraped = edge_not_scraped(ctx, cluster).await?;
    let shipping = edge_not_shipping(ctx, cluster).await?;
    if scraped.is_empty() && shipping.is_empty() {
        ctx.log(&format!(
            "{AGENTS_NAMESPACE} leaves the ingress zone: its nodes serve their own metrics and logs"
        ));
        return Ok(false);
    }
    Ok(true)
}

/// Takes `release` out of `obs`, where a cluster from before has it,
/// so it can go to its own namespace: a DaemonSet can't move, and two of
/// them would both bind the node's port.
async fn moved(ctx: &Ctx, cluster: &Cluster, release: &Release) -> Result<Outcome> {
    let list = helm(ctx, cluster)
        .args(["list", "-n", NAMESPACE, "--filter"])
        .arg(format!("^{}$", release.name))
        .args(["-o", "json"])
        .read_only()
        .output()
        .await?;
    let releases: Vec<Value> = serde_json::from_str(&list.stdout)?;
    if releases.is_empty() {
        return Ok(Outcome::Ok);
    }
    ctx.log(&format!(
        "moving {} from {NAMESPACE} to {}",
        release.name,
        release.namespace()
    ));
    helm(ctx, cluster)
        .args(["uninstall", release.name, "-n", NAMESPACE, "--wait"])
        .run_step()
        .await
}

/// The kind and name of what runs `release`.
fn workload(release: &Release) -> String {
    let kind = if release.daemon {
        "daemonset"
    } else if release.name == ALERTMANAGER {
        "statefulset"
    } else {
        "deployment"
    };
    format!("{kind}/{}", release.name)
}

/// The tail of a release's logs, and its claim's events for a store, for a
/// failure message.
async fn logs(ctx: &Ctx, cluster: &Cluster, release: &Release) -> String {
    let target = workload(release);
    let namespace = release.namespace();
    let mut runs = vec![vec![
        "logs",
        target.as_str(),
        "--all-containers",
        "--tail=30",
    ]];
    match release.name {
        METRICS => runs.push(vec!["describe", "pvc", METRICS_CLAIM]),
        LOGS => runs.push(vec!["describe", "pvc", LOGS_CLAIM]),
        _ => {}
    }
    let mut text = String::new();
    for args in runs {
        let out = kubectl(ctx, cluster)
            .args(["-n", namespace])
            .args(args.iter().copied())
            .any_code()
            .read_only()
            .output()
            .await;
        if let Ok(out) = out {
            text.push_str(&format!(
                "kubectl {}:\n{}\n",
                args.join(" "),
                out.combined().trim_end()
            ));
        }
    }
    text
}

/// The path under the apiserver that reaches `service`'s `port`, so a
/// query needs nothing but kubectl.
const GIB: f64 = (1u64 << 30) as f64;

/// The nodes of the running pods that mount a store's claim, from
/// `kubectl get pods -o json` of the namespace.
fn claim_nodes(pods: &Value) -> std::collections::BTreeSet<String> {
    pods["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["status"]["phase"] == "Running")
        .filter(|p| {
            p["spec"]["volumes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v["persistentVolumeClaim"]["claimName"].as_str())
                .any(|c| c == METRICS_CLAIM || c == LOGS_CLAIM)
        })
        .filter_map(|p| p["spec"]["nodeName"].as_str().map(str::to_string))
        .collect()
}

/// Each store's claim in a kubelet's `/stats/summary`, with its used and
/// whole size in bytes.
fn claim_use(summary: &str) -> Vec<(String, u64, u64)> {
    let summary: Value = serde_json::from_str(summary).unwrap_or_default();
    summary["pods"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|p| p["volume"].as_array().into_iter().flatten())
        .filter(|v| v["pvcRef"]["namespace"] == NAMESPACE)
        .filter_map(|v| {
            let claim = v["pvcRef"]["name"].as_str()?;
            let capacity = v["capacityBytes"].as_u64().filter(|c| *c > 0)?;
            (claim == METRICS_CLAIM || claim == LOGS_CLAIM).then(|| {
                (
                    claim.to_string(),
                    v["usedBytes"].as_u64().unwrap_or(0),
                    capacity,
                )
            })
        })
        .collect()
}

/// What to do about a store's claim this full, if it's too full.
fn too_full(claim: &str, used: u64, capacity: u64) -> Option<String> {
    let full = used as f64 / capacity as f64;
    if claim == METRICS_CLAIM && full > METRICS_FULL_VERIFY {
        Some(
            "VictoriaMetrics goes read-only when it fills, and drops a month only once all of \
             it is past obs_metrics_retention, so it holds up to the retention and a month more: \
             raise obs_metrics_size (a volume grows in place) or lower obs_metrics_retention"
                .into(),
        )
    } else if claim == LOGS_CLAIM && full > LOGS_FULL {
        Some(format!(
            "VictoriaLogs drops old logs from {LOGS_TRIM_PERCENT}% on and isn't keeping up: \
             raise obs_logs_size or lower obs_logs_retention"
        ))
    } else {
        None
    }
}

/// Whether VictoriaMetrics' own `/metrics` say it's read-only.
fn read_only(metrics: &str) -> bool {
    metrics.lines().any(|l| {
        l.starts_with("vm_storage_is_read_only")
            && l.split_whitespace().last().is_some_and(|v| v != "0")
    })
}

fn proxy(service: &str, port: u16, path: &str) -> String {
    format!("/api/v1/namespaces/{NAMESPACE}/services/{service}:{port}/proxy{path}")
}

/// The value of an instant query's first sample, if it has one.
fn sample(body: &str) -> Option<f64> {
    serde_json::from_str::<Value>(body).ok()?["data"]["result"][0]["value"][1]
        .as_str()?
        .parse()
        .ok()
}

async fn verify(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    if ctx.check() && ctx.deps_changed() {
        return Ok(Outcome::Skipped("checked once it is installed".into()));
    }
    let mut problems = Vec::new();
    for r in RELEASES
        .iter()
        .filter(|r| r.name != ALERTMANAGER || s.mails())
    {
        let rollout = kubectl(ctx, cluster)
            .args(["-n", r.namespace(), "rollout", "status", &workload(r)])
            .arg("--timeout=300s")
            .any_code()
            .read_only()
            .output()
            .await?;
        if !rollout.success() {
            problems.push(format!(
                "{} is not ready: {}",
                workload(r),
                rollout.combined().trim()
            ));
        }
    }

    let p = &s.placement;
    for (claim_name, want) in [
        (METRICS_CLAIM, &p.metrics_class),
        (LOGS_CLAIM, &p.logs_class),
    ] {
        let claim = get_json(ctx, cluster, &["-n", NAMESPACE, "get", "pvc", claim_name]).await?;
        let class = claim["spec"]["storageClassName"]
            .as_str()
            .unwrap_or_default();
        if class != want {
            problems.push(format!(
                "the claim {claim_name} is in class {class}, not {want}"
            ));
        }
        if claim["status"]["phase"] != "Bound" {
            problems.push(format!(
                "the claim {claim_name} is {}, not Bound",
                claim["status"]["phase"].as_str().unwrap_or("unknown")
            ));
        } else if let Some(pv) = claim["spec"]["volumeName"].as_str() {
            let volume = get_json(ctx, cluster, &["get", "pv", pv]).await?;
            let driver = volume["spec"]["csi"]["driver"].as_str().unwrap_or("none");
            if driver != DRIVER {
                problems.push(format!("the volume {pv} comes from {driver}, not {DRIVER}"));
            } else {
                // The location the driver created the volume in.
                let location = volume["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .flat_map(|t| t["matchExpressions"].as_array().into_iter().flatten())
                    .find(|e| e["key"] == TOPOLOGY_KEY)
                    .and_then(|e| e["values"][0].as_str())
                    .unwrap_or("?");
                ctx.log(&format!(
                    "{claim_name} on {pv} in {location} ({})",
                    volume["spec"]["capacity"]["storage"]
                        .as_str()
                        .unwrap_or("?")
                ));
            }
        }
    }

    let raw = |path: String| {
        kubectl(ctx, cluster)
            .args(["get", "--raw", &path])
            .any_code()
            .read_only()
            .output()
    };

    // How full the volumes are, from the kubelets that mount them: they
    // know even when VictoriaMetrics is read-only (#212).
    let pods = get_json(ctx, cluster, &["-n", NAMESPACE, "get", "pods"]).await?;
    for node in claim_nodes(&pods) {
        let summary = raw(format!("/api/v1/nodes/{node}/proxy/stats/summary")).await?;
        if !summary.success() {
            ctx.note(&format!(
                "can't read how full the volumes on {node} are: {}",
                summary.combined().trim()
            ));
            continue;
        }
        for (claim, used, capacity) in claim_use(&summary.stdout) {
            let line = format!(
                "{claim} is {:.0}% full ({:.1} of {:.1} GiB)",
                100.0 * used as f64 / capacity as f64,
                used as f64 / GIB,
                capacity as f64 / GIB
            );
            match too_full(&claim, used, capacity) {
                Some(fix) => problems.push(format!("{line}: {fix}")),
                None => ctx.log(&line),
            }
        }
    }
    let own = raw(proxy(METRICS, METRICS_PORT, "/metrics")).await?;
    if own.success() && read_only(&own.stdout) {
        problems.push(
            "VictoriaMetrics is read-only, its volume full: it drops every scrape, so the \
             alerts see nothing new; raise obs_metrics_size (a volume grows in place) or \
             lower obs_metrics_retention, and it writes again once there's room"
                .into(),
        );
    }

    // Firing alerts reach someone (#213), and did in the last hour.
    if s.notifiers().is_empty() {
        problems.push(NOWHERE.to_string());
    } else {
        ctx.log(&alerts_go(s));
        let query = |q: &str| proxy(METRICS, METRICS_PORT, &format!("/api/v1/query?query={q}"));
        // sum(increase(vmalert_alerts_send_errors_total[1h]))
        let unsent = sample(
            &raw(query(
                "sum(increase(vmalert_alerts_send_errors_total%5B1h%5D))",
            ))
            .await?
            .stdout,
        );
        if unsent.is_some_and(|n| n >= 1.0) {
            problems.push(format!(
                "the vmalerts failed to send alerts {:.0} times in the last hour: {}",
                unsent.unwrap_or_default(),
                s.notifiers().join(", ")
            ));
        }
        if s.mails() {
            // sum(increase(alertmanager_notifications_failed_total{integration="email"}[1h]))
            let unmailed = sample(
                &raw(query(
                    "sum(increase(alertmanager_notifications_failed_total%7Bintegration%3D%22email%22%7D%5B1h%5D))",
                ))
                .await?
                .stdout,
            );
            if unmailed.is_some_and(|n| n >= 1.0) {
                problems.push(format!(
                    "Alertmanager failed to mail alerts {:.0} times in the last hour, through \
                     Stalwart as {}: its log says why (kubectl -n {NAMESPACE} logs \
                     statefulset/{ALERTMANAGER}); a wrong password goes with a new \
                     {NAMESPACE}/{ALERT_MAIL_SECRET}, which the next sync makes",
                    unmailed.unwrap_or_default(),
                    s.alert_mail_from
                ));
            }
        }
    }

    let query = proxy(
        METRICS,
        METRICS_PORT,
        "/api/v1/query?query=count%20by%20(job)%20(up%20%3D%3D%201)",
    );
    let up = raw(query).await?;
    let jobs: Vec<String> = serde_json::from_str::<Value>(&up.stdout)
        .ok()
        .and_then(|v| v["data"]["result"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .map(|r| {
            format!(
                "{} ({})",
                r["metric"]["job"].as_str().unwrap_or("?"),
                r["value"][1].as_str().unwrap_or("?")
            )
        })
        .collect();
    if jobs.is_empty() {
        // The first scrape can take a moment after a fresh install.
        ctx.note(&format!(
            "VictoriaMetrics has no targets up yet: {}",
            up.combined().trim()
        ));
    } else {
        ctx.log(&format!("scraping {}", jobs.join(", ")));
    }

    let logs_query = proxy(
        LOGS,
        LOGS_PORT,
        "/select/logsql/query?query=_time%3A5m&limit=1",
    );
    let recent = raw(logs_query).await?;
    if !recent.success() || recent.stdout.trim().is_empty() {
        ctx.note(&format!(
            "VictoriaLogs has no logs from the last 5 minutes yet: {}",
            recent.combined().trim()
        ));
    } else {
        ctx.log("container logs are coming in");
    }

    let unscraped = edge_not_scraped(ctx, cluster).await?;
    if unscraped.is_empty() {
        if cluster.nodes.iter().any(|n| n.ingress()) {
            ctx.log("the ingress nodes serve their own node metrics (uzcoded)");
        }
    } else {
        ctx.note(&format!(
            "VictoriaMetrics doesn't scrape the host of {} ({HOST_METRICS_JOB}): \
             `journalctl -u uzcode` there says why (its metrics module)",
            unscraped.join(", ")
        ));
    }

    let waiting = edge_not_shipping(ctx, cluster).await?;
    if waiting.is_empty() {
        if cluster.nodes.iter().any(|n| n.ingress()) {
            ctx.log("the ingress nodes send their own logs and journal (uzcoded)");
        }
    } else {
        ctx.note(&format!(
            "no logs from the daemon on {} in the last 15 minutes: `journalctl -u uzcode` there \
             says why (its logs module)",
            waiting.join(", ")
        ));
    }

    let unwatched = not_watched(ctx, cluster).await?;
    if unwatched.is_empty() {
        ctx.log("Falco watches every node (uzcoded's runtime module), its events alert through vmalert-logs");
    } else {
        ctx.note(&format!(
            "no heartbeat from Falco on {} in the last 30 minutes: `journalctl -u uzcode` there \
             says why (its runtime and logs modules), `journalctl -u {}` what Falco says",
            unwatched.join(", "),
            "falco-modern-bpf"
        ));
    }

    let unbenched = not_benched(ctx, cluster).await?;
    if unbenched.is_empty() {
        ctx.log("kube-bench checks every node (uzcoded's bench module), a regression alerts through vmalert-logs");
    } else {
        ctx.note(&format!(
            "no kube-bench run reported from {} in the last {BENCH_WINDOW} (a node's first waits for k3s \
             to run 10 minutes): `journalctl -u uzcode` there says why (its bench and logs modules)",
            unbenched.join(", ")
        ));
    }

    if s.rustfs {
        let shown = raw(proxy(METRICS, METRICS_PORT, "/vmui/custom-dashboards")).await?;
        let count = serde_json::from_str::<Value>(&shown.stdout)
            .ok()
            .and_then(|v| v["dashboardsSettings"].as_array().map(Vec::len))
            .unwrap_or(0);
        if count == 0 {
            // The sidecar copies them within a minute of starting.
            ctx.note(&format!(
                "vmui has no dashboards yet: {}; kubectl -n {NAMESPACE} logs deployment/{METRICS} \
                 -c dashboards tells why",
                shown.combined().trim()
            ));
        } else {
            ctx.log(&format!(
                "vmui has {count} dashboards: uz forward {NAMESPACE}, then \
                 http://localhost:{METRICS_PORT}/vmui/#/dashboards"
            ));
        }
    }

    if !problems.is_empty() {
        bail!("{}", problems.join("\n"));
    }
    ctx.note(&format!(
        "query metrics: kubectl get --raw '{}'",
        proxy(METRICS, METRICS_PORT, "/api/v1/query?query=up")
    ));
    ctx.note(&format!(
        "query logs: uz kube logs -e --since 5m, or kubectl get --raw '{}'",
        proxy(
            LOGS,
            LOGS_PORT,
            "/select/logsql/query?query=_time:5m%20error&limit=20"
        )
    ));
    Ok(Outcome::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(webhook: Option<&str>) -> Settings {
        Settings {
            enabled: true,
            metrics_size: "10Gi".into(),
            logs_size: "10Gi".into(),
            metrics_retention: "7d".into(),
            logs_retention: "7d".into(),
            scrape_interval: "1m".into(),
            placement: Placement::new(&layout(&[("w1", "fsn1"), ("w2", "hel1")]), None, None),
            webhook: webhook.map(str::to_string),
            alert_mail: None,
            alert_mail_from: "alerts@example.net".into(),
            mail_host: Some("mail.example.net".into()),
            context: "test".into(),
            alert_groups: Vec::new(),
            rustfs: false,
            dashboards_dir: PathBuf::from("/nonexistent"),
            collector_on_edge: false,
            node_exporter_on_edge: false,
            edge_hosts: Vec::new(),
        }
    }

    /// Hetzner Cloud workers at these locations, and a control plane in
    /// fsn1, the primary location.
    fn layout(workers: &[(&str, &str)]) -> Layout {
        let node = |name: &str, loc: &str, control_plane: bool| hcloud_csi::HNode {
            name: name.into(),
            control_plane,
            location: Some(loc.into()),
            source: hcloud_csi::Source::Label,
            robot: false,
            needs_label: false,
            needs_provider: false,
            needs_region: false,
            taints: Vec::new(),
            ingress: false,
        };
        let mut nodes = vec![node("cp1", "fsn1", true)];
        nodes.extend(workers.iter().map(|(n, l)| node(n, l, false)));
        Layout {
            nodes,
            primary: Some("fsn1".into()),
            ..Layout::default()
        }
    }

    #[test]
    fn metrics_and_logs_go_to_different_locations() {
        let l = layout(&[
            ("w1", "fsn1"),
            ("w2", "hel1"),
            ("w3", "nbg1"),
            ("w4", "nbg1"),
        ]);
        let p = Placement::new(&l, None, None);
        assert_eq!(p.metrics.as_deref(), Some("fsn1"));
        assert_eq!(p.metrics_class, "hcloud-volumes");
        // The busiest location after the primary.
        assert_eq!(p.logs.as_deref(), Some("nbg1"));
        assert_eq!(p.logs_class, "hcloud-volumes-nbg1");
        assert!(p.problems.is_empty());
    }

    #[test]
    fn the_locations_can_be_chosen() {
        let l = layout(&[("w1", "fsn1"), ("w2", "hel1")]);
        let p = Placement::new(&l, Some("hel1"), Some("FSN1"));
        assert_eq!(p.metrics_class, "hcloud-volumes-hel1");
        assert_eq!(p.logs_class, "hcloud-volumes");
        let p = Placement::new(&l, Some("nbg1"), None);
        assert!(p.problems[0].contains("obs_metrics_location 'nbg1'"));
    }

    #[test]
    fn one_location_only_when_asked() {
        let l = layout(&[("w1", "fsn1"), ("w2", "fsn1")]);
        let p = Placement::new(&l, None, None);
        assert!(p.logs.is_none());
        assert!(p.problems[0].contains("obs_logs_location: fsn1"));
        let p = Placement::new(&l, None, Some("fsn1"));
        assert_eq!(p.logs.as_deref(), Some("fsn1"));
        assert!(p.problems.is_empty());
    }

    #[test]
    fn control_planes_hold_no_store() {
        // cp1 is in fsn1, but no worker is.
        let p = Placement::new(&layout(&[("w1", "hel1"), ("w2", "nbg1")]), None, None);
        assert_eq!(p.metrics.as_deref(), Some("hel1"));
        assert_eq!(p.metrics_class, "hcloud-volumes-hel1");
        assert_eq!(p.logs.as_deref(), Some("nbg1"));
    }

    fn release(name: &str) -> &'static Release {
        RELEASES.iter().find(|r| r.name == name).unwrap()
    }

    #[test]
    fn keeps_the_stores_on_hetzner_volumes() {
        let s = settings(None);
        let claims = s.claims("10Gi", "20Gi");
        let items = claims["items"].as_array().unwrap();
        assert_eq!(items[0]["metadata"]["name"], METRICS_CLAIM);
        assert_eq!(items[1]["spec"]["resources"]["requests"]["storage"], "20Gi");
        assert_eq!(items[0]["spec"]["storageClassName"], "hcloud-volumes");
        assert_eq!(items[1]["spec"]["storageClassName"], "hcloud-volumes-hel1");
        for (name, claim) in [(METRICS, METRICS_CLAIM), (LOGS, LOGS_CLAIM)] {
            let server = &s.values(release(name))["server"];
            assert_eq!(server["mode"], "deployment");
            assert_eq!(server["persistentVolume"]["existingClaim"], claim);
        }
    }

    #[test]
    fn stores_run_on_hetzner_workers_only() {
        let s = settings(None);
        for name in [METRICS, LOGS] {
            let exprs = &s.values(release(name))["server"]["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
                ["nodeSelectorTerms"][0]["matchExpressions"];
            let exprs = exprs.as_array().unwrap();
            assert!(exprs.contains(&json!({"key": CONTROL_PLANE, "operator": "DoesNotExist"})));
            assert!(
                exprs.contains(
                    &json!({"key": PROVIDER_KEY, "operator": "In", "values": [PROVIDER]})
                )
            );
        }
    }

    #[test]
    fn the_stores_run_under_restricted_pod_security() {
        let s = Settings {
            rustfs: true,
            ..settings(None)
        };
        for name in [METRICS, "vmalert", LOG_ALERTS, LOGS] {
            let server = &s.values(release(name))["server"];
            assert_eq!(server["podSecurityContext"]["enabled"], true, "{name}");
            let mut containers =
                vec![json!({"name": name, "securityContext": server["securityContext"]})];
            containers.extend(
                server["extraContainers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .cloned(),
            );
            let pod = json!({
                "securityContext": server["podSecurityContext"],
                "volumes": server["extraVolumes"],
                "initContainers": server["initContainers"],
                "containers": containers,
            });
            assert_eq!(
                crate::kube::restricted_violations(&pod),
                Vec::<String>::new(),
                "{name}"
            );
        }
        for r in RELEASES {
            assert_eq!(r.namespace() == AGENTS_NAMESPACE, r.daemon, "{}", r.name);
        }
        let agents = &namespaces(&[], false)["items"][1]["metadata"];
        assert_eq!(agents["name"], AGENTS_NAMESPACE);
        assert_eq!(
            agents["labels"]["pod-security.kubernetes.io/enforce"],
            "privileged"
        );
        // Not on the edge (#26), but while a collector waits there.
        assert!(agents["labels"][ZONE_TAINT_KEY].is_null());
        let waiting = &namespaces(&[], true)["items"][1]["metadata"];
        assert_eq!(waiting["labels"][ZONE_TAINT_KEY], ZONE_INGRESS);
    }

    #[test]
    fn collectors_run_everywhere_but_the_untrusted_zones() {
        let s = settings(None);
        let on_edge = |v: &Value| {
            v["tolerations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["value"] == ZONE_INGRESS)
        };
        // The edge ships its own logs (#25) and serves its own metrics
        // (#26), once it does.
        assert!(!on_edge(&s.values(release(NODE_EXPORTER))));
        assert!(!on_edge(&s.values(release(COLLECTOR))));
        let waiting = Settings {
            collector_on_edge: true,
            node_exporter_on_edge: true,
            ..settings(None)
        };
        assert!(on_edge(&waiting.values(release(COLLECTOR))));
        assert!(on_edge(&waiting.values(release(NODE_EXPORTER))));
        for r in RELEASES.iter().filter(|r| r.daemon) {
            let tolerations = waiting.values(r)["tolerations"].clone();
            assert_eq!(tolerations, collector_tolerations(true), "{}", r.name);
            for t in tolerations.as_array().unwrap() {
                // Nothing that tolerates every NoExecute taint, nor a
                // zone but ingress and the controllers.
                assert!(t["key"].is_string() || t["effect"] == "NoSchedule", "{t}");
                if t["key"] == ZONE_TAINT_KEY {
                    assert!(
                        t["value"] == ZONE_INGRESS || t["value"] == controllers::ZONE,
                        "{t}"
                    );
                }
            }
        }
    }

    #[test]
    fn victoria_logs_says_which_zones_ship_from_the_host() {
        let v = settings(None).values(release(LOGS));
        let notes = &v["server"]["service"]["annotations"];
        assert_eq!(notes[HOST_LOGS_ANNOTATION], ZONE_INGRESS);
        assert_eq!(notes["prometheus.io/scrape"], "true");
        let answer = "{\"host\":\"ingress-1\"}\n{\"host\":\"ingress-2\"}\n";
        assert_eq!(
            shipping_hosts(answer).into_iter().collect::<Vec<_>>(),
            ["ingress-1", "ingress-2"]
        );
    }

    #[test]
    fn victoria_metrics_scrapes_the_edges_hosts() {
        let edge = |name: &str, cidr: &str| Node {
            name: name.into(),
            labels: [(
                crate::kube::cluster::ZONE_LABEL.to_string(),
                ZONE_INGRESS.to_string(),
            )]
            .into(),
            pod_cidrs: vec![cidr.into()],
            ..Node::default()
        };
        let worker = Node {
            name: "w1".into(),
            pod_cidrs: vec!["10.42.2.0/24".into()],
            ..Node::default()
        };
        let nodes = [
            edge("ingress-1", "10.42.7.0/24"),
            worker,
            edge("ingress-2", "10.42.8.0/24"),
        ];
        let s = Settings {
            edge_hosts: edge_targets(&nodes),
            ..settings(None)
        };
        assert_eq!(
            s.edge_hosts,
            [
                ("ingress-1".to_string(), "10.42.7.0:9110".to_string()),
                ("ingress-2".to_string(), "10.42.8.0:9110".to_string()),
            ]
        );
        let server = &s.values(release(METRICS))["server"];
        assert_eq!(
            server["service"]["annotations"][HOST_METRICS_ANNOTATION],
            ZONE_INGRESS
        );
        let jobs = server["scrape"]["extraScrapeConfigs"].as_array().unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0]["job_name"], HOST_METRICS_JOB);
        assert_eq!(
            jobs[0]["static_configs"][1],
            json!({"targets": ["10.42.8.0:9110"], "labels": {"node": "ingress-2", "service": "node-exporter"}})
        );
        assert_eq!(server["scrape"]["enabled"], true);
        assert_eq!(
            server["scrape"]["config"]["global"]["scrape_interval"],
            "1m"
        );
        assert_eq!(server["retentionPeriod"], "7d");
        assert_eq!(server["extraArgs"]["promscrape.configCheckInterval"], "1m");
        // No ingress node, no job.
        let none = settings(None).values(release(METRICS));
        assert_eq!(none["server"]["scrape"]["extraScrapeConfigs"], json!([]));

        let answer = r#"{"status":"success","data":{"resultType":"vector","result":[
            {"metric":{"__name__":"up","job":"node-exporter-hosts","node":"ingress-2"},"value":[1,"1"]}]}}"#;
        assert_eq!(
            scraped_nodes(answer).into_iter().collect::<Vec<_>>(),
            ["ingress-2"]
        );
        assert!(scraped_nodes("not json").is_empty());
    }

    #[test]
    fn kube_state_metrics_reads_no_secret() {
        let ksm = settings(None).values(release("kube-state-metrics"));
        assert_eq!(ksm["collectorsExclude"], json!(["secrets"]));
        assert_eq!(ksm["tolerations"], json!([controllers::toleration()]));
        let alerts = settings(None).values(release("vmalert"));
        assert_eq!(
            alerts["server"]["tolerations"],
            json!([controllers::toleration()])
        );
        let items = namespaces(&[], true)["items"].as_array().unwrap().clone();
        for ns in items.iter().filter(|o| o["kind"] == "Namespace") {
            assert_eq!(
                ns["metadata"]["labels"][controllers::NAMESPACE_LABEL],
                "true"
            );
        }
    }

    #[test]
    fn alerts_go_to_the_webhook_when_there_is_one() {
        let off = settings(None).values(release("vmalert"));
        assert_eq!(off["server"]["extraArgs"]["notifier.blackhole"], true);
        assert!(off["server"].get("notifier").is_none());
        let on = settings(Some("http://agent:8080")).values(release("vmalert"));
        assert_eq!(on["server"]["notifier"]["url"], "http://agent:8080");
        assert!(on["server"].get("extraArgs").is_none());
    }

    fn mailing(webhook: Option<&str>) -> Settings {
        Settings {
            alert_mail: Some("ada@example.com".into()),
            ..settings(webhook)
        }
    }

    #[test]
    fn alerts_are_mailed_through_alertmanager() {
        let s = mailing(None);
        for name in ["vmalert", LOG_ALERTS] {
            let server = &s.values(release(name))["server"];
            assert_eq!(
                server["notifier"]["url"], "http://alertmanager:9093",
                "{name}"
            );
            assert!(
                server["extraArgs"].get("notifier.blackhole").is_none(),
                "{name}"
            );
        }
        // With a webhook too, to both.
        let both = mailing(Some("http://agent:8080")).values(release("vmalert"));
        assert_eq!(
            both["server"]["notifier"]["url"],
            json!(["http://agent:8080", "http://alertmanager:9093"])
        );
        // Without the cluster's Stalwart, nothing is mailed.
        let no_mail = Settings {
            mail_host: None,
            ..mailing(None)
        };
        assert!(!no_mail.mails());
        assert!(no_mail.notifiers().is_empty());
        assert!(alerts_go(&no_mail).starts_with("warning: firing alerts go nowhere"));
        assert!(alerts_go(&s).contains("mailed to ada@example.com from alerts@example.net"));
    }

    #[test]
    fn alertmanager_mails_through_its_caller_gate() {
        let v = mailing(None).values(release(ALERTMANAGER));
        let mail = &v["config"]["receivers"][0]["email_configs"][0];
        assert_eq!(v["config"]["route"]["receiver"], "mail");
        assert_eq!(mail["to"], "ada@example.com");
        assert_eq!(mail["from"], "test alerts <alerts@example.net>");
        assert_eq!(mail["smarthost"], "127.0.0.1:465");
        assert_eq!(mail["auth_username"], "alerts@example.net");
        assert_eq!(
            mail["auth_password_file"],
            "/etc/alertmanager-smtp/password"
        );
        assert_eq!(mail["tls_config"]["server_name"], "mail.example.net");
        assert_eq!(mail["send_resolved"], true);
        assert!(
            mail["headers"]["Subject"]
                .as_str()
                .unwrap()
                .ends_with(" on test")
        );
        assert_eq!(v["automountServiceAccountToken"], false);
        assert_eq!(v["persistence"]["enabled"], false);
        assert!(v["podAnnotations"]["uzcode.ai/mesh-caller-config"].is_string());
        assert_eq!(v["extraVolumes"].as_array().unwrap().len(), 4);
        assert_eq!(
            alerts_caller().identity(),
            "spiffe://cluster.local/ns/obs/svc/alertmanager"
        );
        assert_eq!(workload(release(ALERTMANAGER)), "statefulset/alertmanager");
        // The chart's own container context, which these values keep.
        let chart_sc = json!({
            "allowPrivilegeEscalation": false,
            "capabilities": {"drop": ["ALL"]},
            "readOnlyRootFilesystem": true,
            "runAsNonRoot": true,
            "runAsUser": 65534,
            "runAsGroup": 65534,
            "seccompProfile": {"type": "RuntimeDefault"},
        });
        let pod = json!({
            "securityContext": v["podSecurityContext"],
            "volumes": v["extraVolumes"],
            "initContainers": v["extraInitContainers"],
            "containers": [{"name": ALERTMANAGER, "securityContext": chart_sc}],
        });
        assert_eq!(
            crate::kube::restricted_violations(&pod),
            Vec::<String>::new()
        );
    }

    #[test]
    fn reads_a_sample() {
        let body = r#"{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"3"]}]}}"#;
        assert_eq!(sample(body), Some(3.0));
        assert_eq!(sample(r#"{"data":{"result":[]}}"#), None);
        assert_eq!(sample("not json"), None);
    }

    #[test]
    fn falcos_events_alert_through_victoria_logs() {
        let s = settings(Some("http://agent:8080"));
        let v = s.values(release(LOG_ALERTS));
        let server = &v["server"];
        assert_eq!(server["datasource"]["url"], "http://vlsingle:9428");
        assert_eq!(server["notifier"]["url"], "http://agent:8080");
        assert_eq!(server["extraArgs"]["rule.defaultRuleType"], "vlogs");
        let off = settings(None).values(release(LOG_ALERTS));
        assert_eq!(off["server"]["extraArgs"]["notifier.blackhole"], true);
        let group = &server["config"]["alerts"]["groups"][0];
        assert_eq!(group["type"], "vlogs");
        let rule = &group["rules"][0];
        assert_eq!(rule["alert"], "RuntimeDetection");
        let expr = rule["expr"].as_str().unwrap();
        assert!(
            expr.starts_with("journal.identifier:=falco falco.rule:* "),
            "{expr}"
        );
        assert!(
            expr.contains(&format!("-falco.rule:=\"{FALCO_HEARTBEAT}\"")),
            "{expr}"
        );
        // gVisor's own ptrace is left out, a pod's that looks like it isn't:
        // that one has a namespace.
        assert!(
            expr.contains(&format!(" -({GVISOR_PTRACE}) | stats ")),
            "{expr}"
        );
        assert!(GVISOR_PTRACE.ends_with("falco.k8s.ns.name:=\"\""));
        assert!(expr.contains("| stats by (host, falco.rule, "), "{expr}");
        assert!(expr.contains("falco.k8s.pod.name as pod"), "{expr}");
        assert_eq!(rule["keep_firing_for"], RUNTIME_KEEP);
        // Every node sends its events to VictoriaLogs.
        let logs = s.values(release(LOGS));
        assert_eq!(
            logs["server"]["service"]["annotations"][RUNTIME_ANNOTATION],
            "*"
        );
        assert!(WATCHED_QUERY.contains("metrics%20snapshot"));
    }

    #[test]
    fn a_break_glass_change_alerts_through_victoria_logs() {
        let v = settings(Some("http://agent:8080")).values(release(LOG_ALERTS));
        let group = &v["server"]["config"]["alerts"]["groups"][2];
        assert_eq!(group["name"], "iam");
        assert_eq!(group["type"], "vlogs");
        let rule = &group["rules"][0];
        assert_eq!(rule["alert"], "BreakGlass");
        let expr = rule["expr"].as_str().unwrap();
        assert!(
            expr.starts_with(&format!(
                "_time:{BREAK_GLASS_WINDOW} kubernetes.pod_namespace:=iam \"audit: break-glass\" | stats count() "
            )),
            "{expr}"
        );
        // No change, no row, no alert.
        assert!(expr.ends_with("| filter changes:>0"), "{expr}");
    }

    #[test]
    fn a_k3s_that_exits_alerts_through_victoria_logs() {
        let v = settings(Some("http://agent:8080")).values(release(LOG_ALERTS));
        let group = &v["server"]["config"]["alerts"]["groups"][3];
        assert_eq!(group["name"], "k3s");
        assert_eq!(group["type"], "vlogs");
        let rule = &group["rules"][0];
        assert_eq!(rule["alert"], "K3sExited");
        let expr = rule["expr"].as_str().unwrap();
        assert!(
            expr.starts_with(&format!(
                "_time:{K3S_EXIT_WINDOW} journal.identifier:=systemd systemd.unit:~"
            )),
            "{expr}"
        );
        assert!(expr.contains("\"Main process exited\""), "{expr}");
        assert!(expr.contains("| stats by (host, systemd.unit, "), "{expr}");
        assert!(expr.contains("| filter exits:>0"), "{expr}");
    }

    #[test]
    fn a_mesh_certificate_about_to_end_alerts_through_victoria_logs() {
        let v = settings(Some("http://agent:8080")).values(release(LOG_ALERTS));
        let group = &v["server"]["config"]["alerts"]["groups"][4];
        assert_eq!(group["name"], "mesh");
        assert_eq!(group["type"], "vlogs");
        let rule = &group["rules"][0];
        assert_eq!(rule["alert"], "MeshCertificateEnding");
        let expr = rule["expr"].as_str().unwrap();
        assert!(
            expr.starts_with(
                "_time:15m kubernetes.container_name:in(mesh-gate, mesh-caller) \
                 \"mesh certificate ends\" | extract "
            ),
            "{expr}"
        );
        // The last line of each decides, so a renewed one ends it.
        assert!(expr.contains("row_max(_time, ends, days)"), "{expr}");
        assert!(expr.contains("| filter days:=0 "), "{expr}");
    }

    #[test]
    fn a_kube_bench_regression_alerts_through_victoria_logs() {
        let v = settings(Some("http://agent:8080")).values(release(LOG_ALERTS));
        let group = &v["server"]["config"]["alerts"]["groups"][1];
        assert_eq!(group["name"], "kube-bench");
        assert_eq!(group["type"], "vlogs");
        let rule = &group["rules"][0];
        assert_eq!(rule["alert"], "KubeBenchRegression");
        let expr = rule["expr"].as_str().unwrap();
        assert!(
            expr.starts_with(&format!(
                "_time:{BENCH_WINDOW} journal.identifier:=kube-bench bench.id:* "
            )),
            "{expr}"
        );
        // A node's latest result for each check, regressed or not.
        assert!(
            expr.contains("| stats by (host, bench.id) row_max(_time, bench.regressed, "),
            "{expr}"
        );
        assert!(
            expr.contains(
                "| filter bench.regressed:=true | stats by (host, bench.id, bench.text) "
            ),
            "{expr}"
        );
        assert!(
            rule["annotations"]["summary"]
                .as_str()
                .unwrap()
                .contains("{{ $labels.check }}")
        );
        assert!(BENCHED_QUERY.contains(&format!("_time%3A{}", BENCH_WINDOW)));
        assert!(BENCHED_QUERY.contains("bench.summary%3A%3Dtrue"));
    }

    #[test]
    fn the_stores_volumes_alert_before_they_fill() {
        let groups = settings(None).rule_groups();
        let rules = groups[0]["rules"].as_array().unwrap();
        let expr = |name: &str| {
            rules
                .iter()
                .find(|r| r["alert"] == name)
                .and_then(|r| r["expr"].as_str())
                .unwrap()
                .to_string()
        };
        assert_eq!(
            expr("MetricsVolumeFilling"),
            "kubelet_volume_stats_used_bytes{namespace=\"obs\",persistentvolumeclaim=\"vmsingle-data\"} \
             / kubelet_volume_stats_capacity_bytes{namespace=\"obs\",persistentvolumeclaim=\"vmsingle-data\"} \
             > 0.8"
        );
        assert!(expr("MetricsVolumeFullSoon").starts_with(
            "predict_linear(kubelet_volume_stats_available_bytes{namespace=\"obs\",persistentvolumeclaim=\"vmsingle-data\"}[1d]"
        ));
        assert!(expr("LogsVolumeFilling").contains("vlsingle-data\"} > 0.9"));
        // Past the point VictoriaLogs trims at, or it would always fire.
        assert!(LOGS_FULL * 100.0 > f64::from(LOGS_TRIM_PERCENT));
        const { assert!(METRICS_FULL_ALERT < METRICS_FULL_VERIFY) };
        let summary = rules
            .iter()
            .find(|r| r["alert"] == "MetricsVolumeFilling")
            .unwrap()["annotations"]["summary"]
            .as_str()
            .unwrap();
        assert!(summary.starts_with("obs/vmsingle-data is {{ $value | humanizePercentage }} full"));
    }

    #[test]
    fn verify_reads_how_full_the_volumes_are() {
        let pods = json!({"items": [
            {"spec": {"nodeName": "w1", "volumes": [{"persistentVolumeClaim": {"claimName": METRICS_CLAIM}}]},
             "status": {"phase": "Running"}},
            {"spec": {"nodeName": "w9", "volumes": [{"persistentVolumeClaim": {"claimName": LOGS_CLAIM}}]},
             "status": {"phase": "Failed"}},
            {"spec": {"nodeName": "w2", "volumes": [{"emptyDir": {}}]}, "status": {"phase": "Running"}},
        ]});
        assert_eq!(claim_nodes(&pods).into_iter().collect::<Vec<_>>(), ["w1"]);

        let summary = json!({"pods": [
            {"volume": [{"pvcRef": {"name": METRICS_CLAIM, "namespace": NAMESPACE},
                         "usedBytes": 10353115136u64, "capacityBytes": 10464022528u64}]},
            {"volume": [{"pvcRef": {"name": "registry-data", "namespace": "registry"},
                         "usedBytes": 1, "capacityBytes": 2}, {"name": "tmp"}]},
        ]})
        .to_string();
        assert_eq!(
            claim_use(&summary),
            [(METRICS_CLAIM.to_string(), 10353115136, 10464022528)]
        );
        assert!(claim_use("not json").is_empty());

        assert!(too_full(METRICS_CLAIM, 86, 100).is_some());
        assert!(too_full(METRICS_CLAIM, 84, 100).is_none());
        // VictoriaLogs sits near 80% by design.
        assert!(too_full(LOGS_CLAIM, 86, 100).is_none());
        assert!(too_full(LOGS_CLAIM, 91, 100).is_some());

        assert!(read_only(
            "# TYPE vm_storage_is_read_only gauge\nvm_storage_is_read_only{path=\"/storage\"} 1\n"
        ));
        assert!(!read_only("vm_storage_is_read_only{path=\"/storage\"} 0\n"));
        assert!(!read_only(""));
    }

    #[test]
    fn extra_rule_groups_follow_the_built_in_one() {
        let mut s = settings(None);
        s.alert_groups = vec![json!({"name": "mine", "rules": []})];
        let groups = s.rule_groups();
        assert_eq!(groups[0]["name"], "cluster");
        assert_eq!(groups[1]["name"], "mine");
    }

    #[test]
    fn dashboards_come_with_rustfs() {
        let s = settings(None);
        assert!(
            s.values(release(METRICS))["server"]
                .get("extraContainers")
                .is_none()
        );
        let s = Settings {
            rustfs: true,
            ..settings(None)
        };
        let server = &s.values(release(METRICS))["server"];
        assert_eq!(
            server["extraArgs"]["vmui.customDashboardsPath"],
            DASHBOARDS_PATH
        );
        let sidecar = &server["extraContainers"][0];
        assert_eq!(sidecar["image"], RCLONE_IMAGE);
        assert_eq!(
            sidecar["env"][3]["valueFrom"]["secretKeyRef"]["name"],
            DASHBOARDS_SECRET
        );
        // VictoriaMetrics only reads what the sidecar writes.
        assert_eq!(server["extraVolumeMounts"][0]["readOnly"], true);
        // It reaches RustFS through its caller gate, by its certificate
        // (#191).
        assert_eq!(sidecar["env"][2]["value"], "http://127.0.0.1:9000");
        assert_eq!(server["initContainers"][0]["name"], "mesh-caller");
        assert_eq!(server["extraVolumes"].as_array().unwrap().len(), 4);
        assert!(server["podAnnotations"]["uzcode.ai/mesh-caller-config"].is_string());
        assert_eq!(
            dashboards_caller().identity(),
            "spiffe://cluster.local/ns/obs/svc/vmsingle"
        );
    }

    #[test]
    fn the_built_in_dashboards_are_valid() {
        let files = dashboard_files(Path::new("/nonexistent")).unwrap();
        assert!(files.contains_key("cluster.json"));
    }

    #[test]
    fn broken_dashboards_are_caught() {
        assert!(check_dashboard("{").is_err());
        assert!(check_dashboard(r#"{"title": "empty"}"#).is_err());
        assert!(check_dashboard(r#"{"rows": [{"panels": [{"title": "x"}]}]}"#).is_err());
        assert!(
            check_dashboard(r#"{"rows": [{"panels": [{"expr": ["up"], "width": 13}]}]}"#).is_err()
        );
        assert!(check_dashboard(r#"{"rows": [{"panels": [{"expr": "up"}]}]}"#).is_err());
        assert!(check_dashboard(r#"{"rows": [{"panels": [{"expr": ["up"], "x": 1}]}]}"#).is_ok());
    }

    #[test]
    fn yours_replace_the_built_in_ones() {
        let dir = std::env::temp_dir().join(format!("uz-obs-dashboards-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mine = r#"{"title": "mine", "rows": [{"panels": [{"expr": ["up"]}]}]}"#;
        std::fs::write(dir.join("cluster.json"), mine).unwrap();
        std::fs::write(dir.join("notes.txt"), "not a dashboard").unwrap();
        let files = dashboard_files(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files["cluster.json"], mine);
    }

    #[test]
    fn the_reader_only_reads_its_bucket() {
        let policy = read_policy().to_string();
        assert!(!policy.contains("Put") && !policy.contains("Delete") && !policy.contains("s3:*"));
        assert!(policy.contains(&format!("arn:aws:s3:::{DASHBOARDS}/*")));
    }

    #[test]
    fn every_release_has_values() {
        let s = settings(None);
        for r in RELEASES {
            assert!(s.values(r).is_object(), "{}", r.name);
        }
    }

    #[test]
    fn only_what_uses_the_api_keeps_its_token() {
        let s = settings(None);
        for r in RELEASES {
            let v = s.values(r);
            // Each chart says it its own way.
            let mounts = match r.name {
                "node-exporter" => &v["serviceAccount"]["automountServiceAccountToken"],
                "kube-state-metrics" => &v["automountServiceAccountToken"],
                METRICS => &v["server"]["serviceAccount"]["automountToken"],
                "vmalert" | LOG_ALERTS | LOGS => &v["serviceAccount"]["automountToken"],
                "vl-collector" => &v["serviceAccount"]["automount"],
                ALERTMANAGER => &v["automountServiceAccountToken"],
                other => panic!("no token setting for {other}"),
            };
            let kind = if r.daemon {
                "DaemonSet"
            } else if r.name == ALERTMANAGER {
                "StatefulSet"
            } else {
                "Deployment"
            };
            let listed =
                crate::kube::roles::tokens::may_mount(r.namespace(), &format!("{kind}/{}", r.name));
            assert_eq!(mounts, &json!(listed), "{}", r.name);
        }
        // VictoriaLogs runs on the default account, which mounts none.
        assert_eq!(s.values(release(LOGS))["serviceAccount"]["name"], "default");
    }

    #[test]
    fn both_namespaces_take_only_what_their_pods_need() {
        let cp = Node {
            name: "cp-1".into(),
            control_plane: true,
            pod_cidrs: vec!["10.42.4.0/24".into()],
            ..Node::default()
        };
        let edge = Node {
            name: "ingress-1".into(),
            labels: [(
                crate::kube::cluster::ZONE_LABEL.to_string(),
                ZONE_INGRESS.to_string(),
            )]
            .into(),
            pod_cidrs: vec!["10.42.7.0/24".into()],
            ..Node::default()
        };
        let m = namespaces(&[cp, edge], false);
        assert_eq!(
            netpol::problems(&m, &[NAMESPACE, AGENTS_NAMESPACE]),
            Vec::<String>::new()
        );
        let from =
            |name: &str| netpol::find(&m, NAMESPACE, name).unwrap()["spec"]["ingress"][0].clone();
        assert_eq!(
            from("from-the-collector")["from"][0]["podSelector"]["matchLabels"],
            json!({"app.kubernetes.io/instance": "vl-collector"})
        );
        // Every node's host reaches VictoriaLogs' port, nothing else.
        let hosts = netpol::find(&m, NAMESPACE, HOSTS_POLICY).unwrap();
        assert_eq!(
            hosts["spec"]["podSelector"]["matchLabels"],
            release_labels(LOGS)
        );
        assert_eq!(
            hosts["spec"]["ingress"][0]["from"],
            json!([
                {"ipBlock": {"cidr": "10.42.4.0/32"}},
                {"ipBlock": {"cidr": "10.42.7.0/32"}},
            ])
        );
        assert!(netpol::find(&m, NAMESPACE, OLD_HOSTS_POLICY).is_none());
        assert_eq!(
            hosts["spec"]["ingress"][0]["ports"],
            json!([{"port": LOGS_PORT, "protocol": "TCP"}])
        );
        let api = from("from-the-control-plane");
        assert_eq!(api["from"], json!([{"ipBlock": {"cidr": "10.42.4.0/32"}}]));
        assert_eq!(api["ports"].as_array().unwrap().len(), 4);
        // The collectors take nothing.
        let agents: Vec<_> = m["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| {
                i["kind"] == "NetworkPolicy" && i["metadata"]["namespace"] == AGENTS_NAMESPACE
            })
            .collect();
        assert_eq!(agents.len(), 1);
        // The scraper is VictoriaMetrics' pods.
        assert_eq!(
            netpol::scraper()["podSelector"]["matchLabels"],
            json!({"app.kubernetes.io/instance": METRICS})
        );
    }
}
