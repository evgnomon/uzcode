// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! iam.clusterlean.com (#170, ADR-0003): one identity per person, for every
//! component, on a database of its own.
//!
//! - Email sign-up, log in, password reset and the mailed codes that finish
//!   them, and the browser's session (`routes/account.rs`, `accounts.rs`);
//!   sign up's bot check, a proof of work made here (`captcha.rs`).
//! - The authenticator app every account has as its second factor, and its
//!   recovery codes (`routes/authenticator.rs`, `authenticator.rs`, #300):
//!   the mailbox alone gets nobody in. There are no app passwords, as one
//!   would go around it.
//! - The OpenID Connect issuer (`routes/oidc.rs`, `oidc.rs`): discovery,
//!   keys, the code flow with PKCE, refresh tokens, userinfo. Its tokens
//!   carry the user's permissions, so a service checks a request without
//!   calling IAM.
//! - The management API, behind `iam.manage` (`routes/manage.rs`), and the
//!   same on the database straight (`uz-iam iam ...`), whose every change
//!   the server writes in the audit log (`break_glass.rs`).
//! - The first owner of a new IAM, the person it's for, made through the
//!   same audited path (`first_owner.rs`, #205).
//! - What IAM holds on a user, for the user to see, export and erase
//!   (`held.rs`, GDPR, #209).
//! - `uz-iam import-api`, the accounts of uz-agent-api's databases.
//! - Paying for membership (`routes/billing.rs`, `billing.rs`): Stripe's
//!   checkout and portal, and its webhook moving `member`'s end.
//!
//! A new identity holds nothing. Roles and groups come with the code (the
//! migrations seed them, as the API's do); who holds which is data.

mod accounts;
mod authenticator;
mod billing;
mod break_glass;
mod captcha;
#[cfg(feature = "cli")]
mod cli;
mod command;
mod config;
mod error;
mod first_owner;
mod held;
mod import;
mod mail;
mod oidc;
mod passkey;
mod routes;
mod store;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result};

use config::Settings;
use store::Store;

/// Everything a request handler needs.
pub struct App {
    pub settings: Settings,
    pub store: Store,
    pub mailer: mail::Mailer,
    pub limits: accounts::Limits,
    /// For the payment provider's API.
    pub http: reqwest::Client,
    /// What a membership costs, as last read from it.
    pub price: billing::PriceCache,
}

const USAGE: &str = "usage: uz-iam serve
       uz-iam migrate
       uz-iam import-api POSTGRES_URL...";

const HELP: &str = "  serve             migrate the database, then serve IAM
  migrate           bring the database up to date and exit
  import-api        copy the accounts of uz-agent-api's databases (its main
                    one and each shard) into IAM's, keeping their ids; running
                    it again brings what's here up to date";

const SETTINGS: &str = "Settings come from UZ_IAM_* variables (and .env): DATABASE_URL, PUBLIC_URL,
SECRET_KEY, BIND, COOKIE_DOMAIN, OIDC_CLIENTS_DIR, BRAND, HOME_URL, SITE_URL
(the console the pages link to), SMTP_HOST, _PORT, _USER, _PASSWORD, _FROM,
CAPTCHA_MAX_NUMBER (how hard sign up's bot check is), APP_REQUIRED (0: an
account may go without an authenticator app), FIRST_OWNER (the email made
owner while nobody is, the person a new IAM is for), and STRIPE_SECRET_KEY,
_PRICE_ID and _WEBHOOK_SECRET, which switch paying on (Stripe's webhook goes to
<PUBLIC_URL>/stripe/webhook).";

fn usage() -> String {
    #[cfg(feature = "cli")]
    let (cli_usage, cli_help) = (format!("\n{}", cli::USAGE), format!("\n{}", cli::HELP));
    #[cfg(not(feature = "cli"))]
    let (cli_usage, cli_help) = (String::new(), String::new());
    format!(
        "{USAGE}\n{}{cli_usage}\n\n{HELP}\n{}{cli_help}\n\n{SETTINGS}",
        command::USAGE,
        command::HELP
    )
}

pub async fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args.iter().any(|arg| matches!(*arg, "-h" | "--help")) {
        println!("{}", usage());
        return Ok(());
    }
    #[cfg(feature = "cli")]
    if cli::wants(&args) {
        return cli::run(&args).await;
    }
    match args.as_slice() {
        ["serve"] => serve(Settings::from_env()?).await,
        ["migrate"] => {
            let store = Store::connect(&Settings::from_env()?.database_url).await?;
            store.migrate().await?;
            println!("IAM's database is up to date");
            Ok(())
        }
        ["import-api", sources @ ..] if !sources.is_empty() => {
            let store = Store::connect(&Settings::from_env()?.database_url).await?;
            store.migrate().await?;
            print!("{}", import::run(&store, sources).await?);
            Ok(())
        }
        ["iam", rest @ ..] => {
            let command = command::parse(rest)?;
            let store = Store::connect(&Settings::from_env()?.database_url).await?;
            print!(
                "{}",
                command::execute(&store, &command, &command::operator()).await?
            );
            Ok(())
        }
        ["help"] => {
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
    settings.check_serving()?;
    let store = Store::connect(&settings.database_url).await?;
    store.migrate().await?;
    break_glass::spawn(store.pool.clone());
    first_owner::settle(&store, settings.first_owner.as_deref()).await;
    let app = std::sync::Arc::new(App {
        mailer: mail::Mailer::from_settings(&settings),
        limits: accounts::Limits::default(),
        http: reqwest::Client::new(),
        price: billing::PriceCache::default(),
        store,
        settings,
    });
    if app.settings.stripe.is_none() {
        tracing::info!("paying is off: the Stripe settings aren't all there");
    }
    let listener = tokio::net::TcpListener::bind(&app.settings.bind)
        .await
        .with_context(|| format!("binding {}", app.settings.bind))?;
    tracing::info!(
        "IAM for {} listening on http://{}",
        app.settings.public_url,
        listener.local_addr()?
    );
    axum::serve(listener, routes::router(app.clone()))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    app.store.pool.close().await;
    Ok(())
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
