// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The loop: every [`EVERY`], a [`round`](vault_sync::round::round) on
//! what's in the vault then. While the vault is down it tries again, and
//! the Secrets stay as they are.

use anyhow::{Context, Result};
use axum::{Router, routing::get};
use kube::Client;
use std::collections::BTreeSet;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uz::bitwarden::{Login, Session};
use uz::kube::roles::vault_sync::{
    LAST_METRIC, LOGIN_ENV, METRICS_PORT, PROBLEMS_METRIC, SECRETS_METRIC,
};
use vault_sync::round::{Report, round};

/// How often it looks.
const EVERY: Duration = Duration::from_secs(120);
/// How often it logs in again: well within a login's two hours.
const LOGIN_FOR: Duration = Duration::from_secs(3600);

#[derive(Default)]
struct Shown {
    last: AtomicU64,
    problems: AtomicU64,
    secrets: AtomicU64,
}

impl Shown {
    fn is(&self, report: &Report) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        self.last.store(now, Ordering::Relaxed);
        self.problems
            .store(report.problems.len() as u64, Ordering::Relaxed);
        self.secrets.store(report.synced as u64, Ordering::Relaxed);
    }

    fn text(&self) -> String {
        [
            (
                LAST_METRIC,
                "When the vault and the Secrets were last compared",
                &self.last,
            ),
            (
                PROBLEMS_METRIC,
                "Items and Secrets the last round left alone, each with a line in the log",
                &self.problems,
            ),
            (
                SECRETS_METRIC,
                "Secrets that are as the vault says",
                &self.secrets,
            ),
        ]
        .map(|(name, help, value)| {
            format!(
                "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {}\n",
                value.load(Ordering::Relaxed)
            )
        })
        .concat()
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vault-sync: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn login() -> Result<Login> {
    let [server, email, password, device] = LOGIN_ENV.map(|(_, name)| {
        std::env::var(name)
            .ok()
            .filter(|v| !v.is_empty())
            .with_context(|| format!("{name} is not set"))
    });
    Ok(Login {
        server: server?,
        email: email?,
        password: password?,
        device: device?,
    })
}

async fn run() -> Result<()> {
    let _ = rustls_graviola::default_provider().install_default();
    let login = login()?;
    let mut config = kube::Config::infer().await.context("finding the cluster")?;
    config.connect_timeout = Some(Duration::from_secs(5));
    config.read_timeout = Some(Duration::from_secs(20));
    config.write_timeout = Some(Duration::from_secs(20));
    let client = Client::try_from(config).context("connecting to the cluster")?;

    let shown = Arc::new(Shown::default());
    let s = shown.clone();
    let app = Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/metrics", get(move || async move { s.text() }));
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", METRICS_PORT))
        .await
        .with_context(|| format!("listening on :{METRICS_PORT}"))?;
    tokio::spawn(async move { axum::serve(listener, app).await });

    let work = async {
        let mut session: Option<(Session, tokio::time::Instant)> = None;
        // A problem is logged when it comes and when it goes, not each round.
        let mut known = BTreeSet::new();
        loop {
            match turn(&client, &login, &mut session).await {
                Ok(report) => {
                    shown.is(&report);
                    for line in &report.done {
                        println!("{line}");
                    }
                    let now: BTreeSet<String> = report.problems.into_iter().collect();
                    for p in now.difference(&known) {
                        eprintln!("left alone: {p}");
                    }
                    for p in known.difference(&now) {
                        println!("no longer: {p}");
                    }
                    known = now;
                }
                Err(e) => {
                    eprintln!("no round: {e:#}");
                    // Whatever went wrong, the next one logs in again.
                    session = None;
                }
            }
            tokio::time::sleep(EVERY).await;
        }
    };
    println!("vault-sync: {} every {}s", login.server, EVERY.as_secs());
    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        () = work => {}
        _ = stop.recv() => {}
    }
    Ok(())
}

async fn turn(
    client: &Client,
    login: &Login,
    session: &mut Option<(Session, tokio::time::Instant)>,
) -> Result<Report> {
    if session
        .as_ref()
        .is_none_or(|(_, since)| since.elapsed() > LOGIN_FOR)
    {
        *session = Some((Session::login(login).await?, tokio::time::Instant::now()));
    }
    let Some((logged_in, _)) = session else {
        unreachable!("just logged in");
    };
    let vault = logged_in.vault().await.context("reading the vault")?;
    round(client, &vault).await
}
