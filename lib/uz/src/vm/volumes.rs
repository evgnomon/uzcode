// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz vm volumes`: Hetzner Cloud Volumes and UpCloud storages attached to
//! no server, and `clean` to delete the ones nothing uses any more (#18).
//!
//! What counts as left over is [`cloud::leftover`]'s: detached, named by
//! no PersistentVolume of the cluster kubectl points at, not protected,
//! ready, and over an hour old. The autoscaler does the same in the
//! cluster on its own, every few minutes; this is for looking, and for
//! cleaning up at once.

use super::{Provider, cloud_credentials};
use anyhow::{Context, Result, bail};
use cloud::Volume;
use cloud::leftover::{self, Verdict};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal, Write};
use std::process::Command;

pub(super) const HELP: &str = "\
usage: uz vm volumes [clean] [--yes] [--provider <hetzner|upcloud>]

Lists the Hetzner Cloud Volumes and UpCloud storages attached to no server:
each one's name, size, location, age, what it costs a month and its labels,
and whether it's left over. With `clean` it deletes the leftovers, printing
each one. Without --provider it looks at every provider it has credentials
for (the ones `uz vm -h` lists).

A detached volume is kept, and never deleted, when:
  - a PersistentVolume of the cluster kubectl points at names it (its
    volumeHandle, its name, or the pv-name label): a pod that's only moving
    detaches its volume for a moment
  - it has delete protection (Hetzner), or the label uzcode-keep=true
  - it isn't ready (being made, copied or backed up)
  - it's under an hour old: a CSI driver makes a volume before its PV
The rest is left over, and costs money for nothing.

Options:
  clean        delete the leftovers; the data on them is gone for good
  -y, --yes    don't ask before deleting (also UZ_YES=1, or `yes: true`);
               without a terminal, `clean` needs it

The autoscaler of a cluster (`uz kube sync -t autoscaler`) deletes the
leftovers by itself: a volume it has seen left over for an hour in a row.
UpCloud keeps a deleted storage's backups.

Examples:
  uz vm volumes
  uz vm volumes --provider hetzner
  uz vm volumes clean --yes
";

/// One provider's detached volumes, judged.
struct Report {
    provider: cloud::Provider,
    credentials: Value,
    total: usize,
    currency: String,
    /// Each detached volume, its verdict and what it costs a month.
    rows: Vec<(Volume, Verdict, Option<f64>)>,
}

pub(super) fn run(provider: Option<Provider>, args: &[String]) -> Result<()> {
    let mut clean = false;
    for arg in args {
        match arg.as_str() {
            "clean" => clean = true,
            "-y" | "--yes" => {}
            other => bail!("unknown argument '{other}'; see 'uz vm volumes -h'"),
        }
    }
    let yes = args.iter().any(|a| a == "-y") || crate::flag::on(args, "--yes");
    let providers = match provider {
        Some(p) => vec![p],
        None => vec![Provider::Hetzner, Provider::UpCloud],
    };
    let (context, named) = match cluster_pvs() {
        Ok((context, pvs)) => (Some(context), leftover::named_by(&pvs)),
        Err(e) if clean => bail!("not deleting anything: can't read the cluster's PVs ({e:#})"),
        Err(e) => {
            eprintln!(
                "uz vm: warning: can't read the cluster's PVs ({e:#}); a volume a PV names may show as left over"
            );
            (None, BTreeMap::new())
        }
    };
    let _ = rustls_graviola::default_provider().install_default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let now = now();
    let mut reports = Vec::new();
    for p in providers {
        let credentials = match cloud_credentials(p.name()) {
            Ok(c) => c,
            Err(e) if provider.is_none() => {
                println!("{}: skipped, no credentials ({e:#})\n", p.name());
                continue;
            }
            Err(e) => return Err(e),
        };
        let cp = cloud::Provider::parse(p.name())?;
        let volumes = runtime
            .block_on(cp.list_volumes(&credentials))
            .with_context(|| format!("listing the {} volumes", p.name()))?;
        let prices = runtime.block_on(cp.volume_prices(&credentials)).ok();
        let total = volumes.len();
        let rows = volumes
            .into_iter()
            .filter(|v| v.servers.is_empty())
            .map(|v| {
                let verdict = leftover::judge(&v, &named, now);
                let cost = prices.as_ref().and_then(|p| p.monthly(&v));
                (v, verdict, cost)
            })
            .collect();
        reports.push(Report {
            provider: cp,
            credentials,
            total,
            currency: prices.map(|p| p.currency).unwrap_or_default(),
            rows,
        });
    }
    for report in &reports {
        print_report(report, context.as_deref(), now, clean);
    }
    let doomed: Vec<(&Report, &Volume)> = reports
        .iter()
        .flat_map(|r| {
            r.rows
                .iter()
                .filter(|(_, verdict, _)| verdict.is_leftover())
                .map(move |(v, _, _)| (r, v))
        })
        .collect();
    if !clean || doomed.is_empty() {
        return Ok(());
    }
    if context.is_none() {
        bail!("not deleting anything without the cluster's PVs");
    }
    if !yes && !confirm(doomed.len())? {
        println!("Nothing deleted.");
        return Ok(());
    }
    let mut failed = 0;
    for (report, volume) in doomed {
        let what = describe(volume, now);
        match runtime.block_on(
            report
                .provider
                .delete_volume(&report.credentials, &volume.id),
        ) {
            Ok(()) => println!("deleted {} volume {what}", report.provider.name()),
            Err(e) => {
                eprintln!(
                    "uz vm: deleting {} volume {what}: {e}",
                    report.provider.name()
                );
                failed += 1;
            }
        }
    }
    if failed > 0 {
        bail!("{failed} volume(s) not deleted");
    }
    Ok(())
}

/// The kube context kubectl uses and its PersistentVolumes.
fn cluster_pvs() -> Result<(String, Value)> {
    let kubectl = |args: &[&str]| -> Result<String> {
        let out = Command::new("kubectl")
            .args(args)
            .output()
            .context("running kubectl")?;
        if !out.status.success() {
            bail!(
                "kubectl {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let context = kubectl(&["config", "current-context"])?.trim().to_string();
    let pvs = serde_json::from_str(&kubectl(&["get", "pv", "-o", "json"])?)
        .context("kubectl get pv: bad JSON")?;
    Ok((context, pvs))
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn age(volume: &Volume, now: i64) -> String {
    leftover::age_secs(volume, now).map_or_else(|| "?".into(), leftover::age_text)
}

/// A volume in one line, for what's deleted: name, id, size, location, age
/// and labels.
fn describe(volume: &Volume, now: i64) -> String {
    let labels = leftover::labels_text(volume);
    format!(
        "{} ({}, {} GB, {}, {} old{}{})",
        volume.name,
        volume.id,
        volume.size_gb,
        volume.location,
        age(volume, now),
        if labels.is_empty() { "" } else { ", " },
        labels
    )
}

fn money(amount: f64, currency: &str) -> String {
    match currency {
        "" => format!("{amount:.2}"),
        c => format!("{amount:.2} {c}"),
    }
}

fn print_report(report: &Report, context: Option<&str>, now: i64, cleaning: bool) {
    let name = report.provider.name();
    let pvs = context.map_or_else(
        || "PVs not read".to_string(),
        |c| format!("PVs from kube context {c}"),
    );
    println!(
        "{name}: {} volumes, {} attached to no server ({pvs})",
        report.total,
        report.rows.len()
    );
    if report.rows.is_empty() {
        println!();
        return;
    }
    println!(
        "  {:<42} {:<38} {:>6} {:<9} {:>5} {:>9}  {:<30} LABELS",
        "NAME", "ID", "SIZE", "LOCATION", "AGE", "MONTHLY", "STATUS"
    );
    let sum = |leftovers: bool| {
        let rows = report
            .rows
            .iter()
            .filter(|(_, v, _)| !leftovers || v.is_leftover());
        let (n, gb, cost) = rows.fold((0, 0, 0.0), |(n, gb, cost), (vol, _, c)| {
            (n + 1, gb + vol.size_gb, cost + c.unwrap_or_default())
        });
        (n, gb, cost)
    };
    for (volume, verdict, cost) in &report.rows {
        let status = match (verdict, context) {
            (Verdict::Leftover, None) => "leftover, unless a PV names it".to_string(),
            (Verdict::Named(pv), _) if *pv == volume.name => "kept: its PV is there".into(),
            _ => verdict.says(),
        };
        println!(
            "  {:<42} {:<38} {:>4} GB {:<9} {:>5} {:>9}  {:<30} {}",
            volume.name,
            volume.id,
            volume.size_gb,
            volume.location,
            age(volume, now),
            cost.map_or_else(|| "?".into(), |c| format!("{c:.2}")),
            status,
            leftover::labels_text(volume)
        );
    }
    let (n, gb, cost) = sum(false);
    println!(
        "  detached: {n} volume(s), {gb} GB, {} a month",
        money(cost, &report.currency)
    );
    let (n, gb, cost) = sum(true);
    println!(
        "  left over: {n} volume(s), {gb} GB, {} a month{}\n",
        money(cost, &report.currency),
        if n > 0 && !cleaning {
            "; `uz vm volumes clean` deletes them"
        } else {
            ""
        }
    );
}

/// Asks on the terminal before deleting; without one, `--yes` is needed.
fn confirm(count: usize) -> Result<bool> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        bail!("not deleting {count} volume(s) without a terminal to ask on: add --yes");
    }
    print!("Delete these {count} volume(s) and the data on them for good? [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    stdin.lock().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "Yes"))
}
