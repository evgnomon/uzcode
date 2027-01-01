// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! uz-agent-api: the HTTP backend for uzcode agent.

mod config;
mod crypto;
mod db;
mod error;
mod extract;
mod identity;
mod migrate;
mod models;
mod oidc;
mod relay;
mod routes;
mod schema;
mod server_tasks;
mod signer;
mod store;
mod tasks;
#[cfg(test)]
mod testing;
// The board's store (#219); the routes under /work come with #221.
#[cfg_attr(not(test), allow(dead_code))]
mod work;
// Drive's own account on the forge: its pull requests, and their merge.
mod work_forge;
// The board's one mail: a parked package, to who approved it.
mod work_mail;
// Work packages, back to Forgejo, one way (#224).
mod work_reflect;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::Value;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use crate::config::Settings;
use crate::db::{Db, Partition};
use crate::store::Store;

// Hetzner and UpCloud, in a crate of their own the autoscaler uses too.
use cloud as providers;

// How often to resume tasks that are parked waiting on a slow provider-side
// operation (e.g. "wait for a server deletion to finish"). See tasks.rs.
const TASK_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Everything a request handler needs.
pub struct App {
    pub settings: Settings,
    pub store: Store,
    pub cipher: crypto::Cipher,
    pub http: reqwest::Client,
    /// iam.clusterlean.com: who's logged in, and what they hold.
    pub identity: identity::Identity,
    /// The hosts' relay sockets and the shells riding them, on this instance.
    pub relay: relay::Hub,
}

impl App {
    /// A user's decrypted credentials for one provider. They live on the
    /// user's own database instance, so the caller has to say which one —
    /// from the authenticated client, or from the task's owner.
    pub async fn decrypted_credentials(
        &self,
        partition: &Partition,
        user_id: &Uuid,
        provider: &str,
    ) -> Result<Option<Value>> {
        let encrypted = self
            .store
            .get_provider_credentials(partition, user_id, provider)
            .await?;
        if encrypted.is_some() {
            self.store
                .touch_provider_credentials(partition, user_id, provider)
                .await?;
        }
        encrypted
            .map(|token| self.cipher.decrypt_json(&token))
            .transpose()
    }
}

async fn sweep_tasks_forever(app: Arc<App>) {
    loop {
        tokio::time::sleep(TASK_SWEEP_INTERVAL).await;
        if let Err(err) = tasks::sweep(&app).await {
            tracing::error!("Task sweep failed: {err:#}");
        }
    }
}

/// How often bootstrap data whose time is up is deleted (#208), and IAM
/// is asked about the identities it hasn't vouched for lately (#210).
/// Every instance does it; deleting what's already gone is nothing.
const RETENTION_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Retention goes live together with the privacy notice that announces
/// it (#211): its first pass deletes the idle provider keys stored now,
/// which can't be undone. Until the notice is out, an API deploy for
/// anything else leaves the stored data alone.
const RETENTION_ON: bool = true;

async fn apply_retention_forever(app: Arc<App>) {
    if !RETENTION_ON {
        tracing::info!("Retention: off until the privacy notice is live (#211)");
        return;
    }
    loop {
        match app.store.apply_retention(chrono::Utc::now()).await {
            Ok(retained) => tracing::info!(
                enrolments = retained.enrolments,
                provider_keys = retained.provider_keys,
                "Retention: deleted bootstrap data whose time is up"
            ),
            Err(err) => tracing::error!("Retention failed: {err:#}"),
        }
        match app.identity.sweep(&app.store, chrono::Utc::now()).await {
            Ok(swept) => tracing::info!(
                there = swept.there,
                gone = swept.gone,
                "Retention: asked IAM about identities it hadn't vouched for lately"
            ),
            Err(err) => tracing::error!("Sweeping identities failed: {err:#}"),
        }
        tokio::time::sleep(RETENTION_INTERVAL).await;
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

const USAGE_LINES: &str = "usage: uz-agent-api [serve]
       uz-agent-api migrate [--status]";

const HELP: &str = "  serve             migrate every database, then serve the API (the default)
  migrate           bring every database up to date and exit
  migrate --status  say what each database has applied and what is pending

Identities, roles and groups are the company's own IAM's (IAM_URL): see uz-iam.";

const SETTINGS: &str = "Settings come from UZCODE_AGENT_* variables (and .env); see the README.";

fn usage() -> String {
    format!("{USAGE_LINES}\n\n{HELP}\n\n{SETTINGS}")
}

async fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args.iter().any(|arg| matches!(*arg, "-h" | "--help")) {
        println!("{}", usage());
        return Ok(());
    }
    match args.as_slice() {
        [] | ["serve"] => serve(Settings::from_env()?).await,
        ["migrate"] => migrate::run(&Settings::from_env()?).await,
        ["migrate", "--status"] => migrate::status(&Settings::from_env()?).await,
        ["-h" | "--help" | "help"] => {
            println!("{}", usage());
            Ok(())
        }
        _ => {
            eprintln!("{}", usage());
            std::process::exit(2);
        }
    }
}

async fn serve(settings: Settings) -> Result<()> {
    settings.require_node_name()?;
    tracing::info!("Starting API instance {:?}", settings.node_name);

    migrate::run(&settings).await?;
    let db = Arc::new(Db::connect(&settings).await?);
    db.seed_shard_ranges().await?;

    let relay = relay::Hub::new(relay::internal_url(&settings).await);
    tracing::info!("Other instances reach this one at {}", relay.internal_url);
    let app = Arc::new(App {
        relay,
        cipher: crypto::Cipher::new(&settings.secret_key),
        store: Store::new(db.clone()),
        identity: identity::Identity::new(&settings, reqwest::Client::new()),
        http: reqwest::Client::new(),
        settings,
    });

    let sweeper = tokio::spawn(sweep_tasks_forever(app.clone()));
    let retention = tokio::spawn(apply_retention_forever(app.clone()));
    let silent = tokio::spawn(work::alive::watch_forever(app.clone()));
    let builds = tokio::spawn(work::watch::look_forever(app.clone()));
    let listener = tokio::net::TcpListener::bind(&app.settings.bind)
        .await
        .with_context(|| format!("binding {}", app.settings.bind))?;
    tracing::info!("Listening on http://{}", listener.local_addr()?);
    axum::serve(listener, routes::router(app))
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    sweeper.abort();
    retention.abort();
    silent.abort();
    builds.abort();
    db.close().await;
    Ok(())
}

#[tokio::main]
async fn main() {
    // One process-wide TLS provider for reqwest and the SMTP client;
    // graviola is pure Rust, like the rest of the workspace.
    let _ = rustls_graviola::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    if let Err(err) = run().await {
        tracing::error!("{err:#}");
        std::process::exit(1);
    }
}
