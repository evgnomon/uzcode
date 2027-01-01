// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uzcode-autoscaler`: keeps each node group of a uzcode cluster at its
//! size and replaces dead nodes (ADR-0002, #93).
//!
//! It runs in the cluster, deployed by `uz kube sync` (the `autoscaler`
//! role), reads the groups `uz kube group apply` delivered, and talks to
//! Hetzner and UpCloud through the `cloud` crate. Two copies run; the one
//! holding the Lease acts, every [`TICK`]. Both serve `/metrics` and
//! `/healthz` on [`PORT`].
//!
//! `uzcode-autoscaler --dry-run` looks once, with your kubeconfig, and
//! prints what it would do, changing nothing. `--no-volume-sweep` (or
//! `UZ_NO_VOLUME_SWEEP=1`) keeps it from deleting leftover volumes, for a
//! cluster that shares its provider account with another one.

mod addresses;
mod api;
mod bastion;
mod decide;
mod egress;
mod kit;
mod lease;
mod metrics;
mod moves;
mod placement;
mod rotate;
mod scaledown;
mod scaler;
mod scaleup;
mod snapshots;
mod spread;
mod status;
mod volumes;

use anyhow::{Context, Result};
use axum::Router;
use axum::routing::get;
use metrics::Metrics;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use uz::kube::groups::{LEASE, NAMESPACE};

/// How often the leader looks and acts.
const TICK: Duration = Duration::from_secs(10);
/// How often while a Floating IP waits for a node coming up, so it's on
/// the node within seconds of it being Ready (#100).
const HURRY_TICK: Duration = Duration::from_secs(2);
/// Where `/metrics` and `/healthz` are.
const PORT: u16 = 9090;

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("uzcode-autoscaler {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("uzcode-autoscaler: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    // The API, the providers and the releases all go over rustls.
    let _ = rustls_graviola::default_provider().install_default();
    // Short timeouts: a controller that's gone may still be behind the
    // `kubernetes` Service for a moment, and a round mustn't hang on it.
    // The API's Floating IP has to be on another controller within 30s of
    // its holder dying (#112), and each request sent to the dead one costs
    // a timeout; a live API answers in milliseconds, and the autoscaler
    // never watches. The write too: kube's default is 295s, and a request
    // written on a pooled connection to the controller just killed waited
    // that long, so the IP moved 5 minutes late (#98).
    let mut config = kube::Config::infer().await.context("finding the cluster")?;
    config.connect_timeout = Some(Duration::from_secs(3));
    config.read_timeout = Some(Duration::from_secs(5));
    config.write_timeout = Some(Duration::from_secs(5));
    config.reset_reader_on_write = true;
    let client = kube::Client::try_from(config.clone()).context("connecting to the cluster")?;
    let probe = api::Probe::new(&config);
    let identity = std::env::var("POD_NAME")
        .ok()
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| format!("uzcode-autoscaler-{}", std::process::id()));
    let metrics = Arc::new(Metrics::default());
    let leader = Arc::new(AtomicBool::new(false));
    if std::env::args().any(|a| a == "--dry-run") {
        let mut scaler = scaler::Scaler::new(client, metrics, leader, &identity).with_probe(probe);
        for line in scaler.dry_run().await? {
            println!("{line}");
        }
        return Ok(());
    }

    let m = metrics.clone();
    let app = Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/metrics", get(move || async move { m.render() }));
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", PORT))
        .await
        .with_context(|| format!("listening on :{PORT}"))?;
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            eprintln!("uzcode-autoscaler: metrics: {e}");
        }
    });

    // The Lease, renewed on its own so a long round can't let it lapse.
    let lease = Arc::new(lease::Lease::new(
        client.clone(),
        NAMESPACE,
        LEASE,
        &identity,
    ));
    let (l, flag, m) = (lease.clone(), leader.clone(), metrics.clone());
    let id = identity.clone();
    let renewing = tokio::spawn(async move {
        loop {
            let held = match l.hold().await {
                Ok(held) => held,
                Err(e) => {
                    eprintln!("uzcode-autoscaler: the Lease: {e:#}");
                    false
                }
            };
            if held != flag.swap(held, Ordering::SeqCst) {
                println!(
                    "{id} {} the Lease",
                    if held { "holds" } else { "doesn't hold" }
                );
            }
            m.set("uz_autoscaler_leader", &[], if held { 1.0 } else { 0.0 });
            tokio::time::sleep(Duration::from_secs(lease::RENEW_SECS)).await;
        }
    });

    // How fresh etcd's snapshots outside the cluster are (#103).
    tokio::spawn(snapshots::watch(client.clone(), metrics.clone()));
    // What brings the cluster back, outside it (#156).
    tokio::spawn(kit::watch(client.clone(), leader.clone(), metrics.clone()));
    // Volumes attached to no server that no PV names, deleted (#18). Not
    // where another cluster's volumes are in the same account: this
    // cluster's PVs don't name those, detached or not (#126).
    let args: Vec<String> = std::env::args().skip(1).collect();
    if uz::flag::on(&args, "--no-volume-sweep") {
        println!("{identity}: leftover volumes are left alone (--no-volume-sweep)");
    } else {
        tokio::spawn(volumes::sweep(
            client.clone(),
            leader.clone(),
            metrics.clone(),
        ));
    }

    println!("{identity}: watching the node groups in {NAMESPACE}");
    let mut scaler =
        scaler::Scaler::new(client, metrics, leader.clone(), &identity).with_probe(probe.clone());
    // Between rounds, the API's holder is watched: when it stops
    // answering, the next round comes at once (#112).
    let wake = scaler.watched.wake.clone();
    tokio::spawn(api::watch(probe, scaler.watched.clone()));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    // A round that failed after one that didn't comes again soon: it most
    // likely sent a request to a controller that just died (#98).
    let mut failed = false;
    loop {
        let mut retry = false;
        if leader.load(Ordering::SeqCst) {
            match scaler.tick().await {
                Ok(()) => failed = false,
                Err(e) => {
                    eprintln!("uzcode-autoscaler: {e:#}");
                    retry = !failed;
                    failed = true;
                }
            }
        }
        let pause = if scaler.hurry || retry {
            HURRY_TICK
        } else {
            TICK
        };
        tokio::select! {
            _ = tokio::time::sleep(pause) => {}
            _ = wake.notified() => {}
            _ = term.recv() => break,
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    renewing.abort();
    leader.store(false, Ordering::SeqCst);
    if let Err(e) = lease.release().await {
        eprintln!("uzcode-autoscaler: giving the Lease up: {e:#}");
    }
    Ok(())
}
