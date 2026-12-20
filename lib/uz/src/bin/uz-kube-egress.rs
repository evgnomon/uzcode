// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-kube-egress`: `uz kube egress`, the egress Floating IPs (#113).

use anyhow::{Context, Result};
use clap::Parser;
use serde_json::Value;
use std::collections::BTreeMap;
use std::process::ExitCode;
use uz::kube::cluster::current_context;
use uz::kube::groups::{
    CONFIG, EGRESS_ANNOTATION, EgressEntry, NAMESPACE, Purpose, groups_from_config,
};
use uz::kube::remote::kubectl;

/// The egress Floating IPs: the addresses chosen traffic leaves the
/// cluster from, wherever its pods run (mail's PTR, HELO and SPF, a third
/// party's allow-list).
///
/// Each is a Floating IP of a group in groups.yaml (`for: egress`), with
/// the `traffic` that leaves from it: pods by namespace or labels, to
/// ports or destinations. The autoscaler gives the IP to a node of the
/// group and moves it like any other; every node's uzcoded routes the
/// picked pods' traffic to that node, which sends it from the IP.
/// Everything else leaves from its own node, as before.
///
/// Lists each egress IP, the node holding it, and what goes out through
/// it now: each rule with the pods it picks and where they run.
#[derive(Parser)]
#[command(name = "uz kube egress", bin_name = "uz kube egress", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT")]
    context: Option<String>,
}

const EXAMPLES: &str = "\
Examples:
  uz kube egress                the egress IPs, who holds them, what leaves from them

An egress IP in groups.yaml (`uz kube group apply` makes it and delivers it):

  groups:
    workers:
      floating_ips:
        - for: egress
          traffic:
            - namespace: mail       # the pods: by namespace, labels or both
              labels: {app: stalwart}
              ports: [25]           # TCP and UDP ports [default: any]
              to: [203.0.113.0/24]  # destinations [default: anywhere outside]

`uz mail configure` adds one for Stalwart's outgoing mail (port 25), and
gives it its name, reverse DNS, SPF and Stalwart's EHLO name.";

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("The egress Floating IPs and what leaves from them");
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(cli)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz kube egress: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn json(context: &str, args: &[&str]) -> Result<Value> {
    let out = kubectl(context, args).await?;
    if out.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&out).context("parsing kubectl's output")
}

async fn run(cli: Cli) -> Result<()> {
    let context = cli.context.map_or_else(current_context, Ok)?;
    let config = json(
        &context,
        &[
            "-n",
            NAMESPACE,
            "get",
            "configmap",
            CONFIG,
            "--ignore-not-found",
            "-o",
            "json",
        ],
    )
    .await?;
    if config.is_null() {
        println!("{context} has no node groups, so no egress IPs: see `uz kube group -h`");
        return Ok(());
    }
    let groups = groups_from_config(&config)?;
    let nodes = json(&context, &["get", "nodes", "-o", "json"]).await?;
    let pods = json(&context, &["get", "pods", "-A", "-o", "json"]).await?;
    // Who holds what, as the nodes say.
    let mut holders: BTreeMap<String, Vec<(String, EgressEntry)>> = BTreeMap::new();
    for n in nodes["items"].as_array().into_iter().flatten() {
        let name = n["metadata"]["name"].as_str().unwrap_or_default();
        let entries: Vec<EgressEntry> = n["metadata"]["annotations"][EGRESS_ANNOTATION]
            .as_str()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        for e in entries {
            holders
                .entry(e.ip.clone())
                .or_default()
                .push((name.to_string(), e));
        }
    }
    let by_ip: BTreeMap<&str, (&str, &str, &str)> = pods["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["spec"]["hostNetwork"] != true)
        .filter_map(|p| {
            Some((
                p["status"]["podIP"].as_str()?,
                (
                    p["metadata"]["namespace"].as_str().unwrap_or_default(),
                    p["metadata"]["name"].as_str().unwrap_or_default(),
                    p["spec"]["nodeName"].as_str().unwrap_or("nowhere"),
                ),
            ))
        })
        .collect();
    let mut any = false;
    for (group_name, group) in &groups {
        for ip in group
            .floating_ips
            .iter()
            .filter(|ip| ip.purpose == Purpose::Egress)
        {
            any = true;
            if ip.ip.is_empty() {
                println!("(not made yet)  group {group_name}: `uz kube group apply` makes it");
                continue;
            }
            let held = holders.get(&ip.ip).cloned().unwrap_or_default();
            let at = match group.ip_home(ip) {
                Some((p, l)) => format!("{p} {l}"),
                None => String::new(),
            };
            let who = match held.as_slice() {
                [] => "held by no node yet: nothing leaves from it".to_string(),
                [(node, _)] => format!("held by {node}"),
                more => format!(
                    "held by {} (more than one says so; the next round of the autoscaler \
                     settles it)",
                    more.iter()
                        .map(|(n, _)| n.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            };
            println!("{}  group {group_name}, {at}, {who}", ip.ip);
            if ip.traffic.is_empty() {
                println!("    no traffic: nothing leaves from it");
            }
            let live = held.first().map(|(_, e)| e);
            for (i, t) in ip.traffic.iter().enumerate() {
                println!("    {}", t.describe());
                let sources = live
                    .and_then(|e| e.traffic.get(i))
                    .map(|r| r.sources.clone())
                    .unwrap_or_default();
                if sources.is_empty() {
                    println!("      no such pod runs now");
                }
                for s in sources {
                    match by_ip.get(s.as_str()) {
                        Some((ns, pod, node)) => println!("      {ns}/{pod} ({s} on {node})"),
                        None => println!("      {s} (a pod that's gone)"),
                    }
                }
            }
        }
    }
    if !any {
        println!(
            "{context} has no egress IPs: add one to a group in groups.yaml (`uz kube egress -h`)"
        );
    }
    Ok(())
}
