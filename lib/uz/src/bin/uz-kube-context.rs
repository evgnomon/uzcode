// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-kube-context`: `uz kube context`, see [`uz::kube::login`].

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use uz::kube::cluster::current_context;
use uz::kube::login::{self, Place, Server};
use uz::work::Where;

/// Kubeconfig contexts that hold nothing secret.
#[derive(Parser)]
#[command(name = "uz kube context", bin_name = "uz kube context", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write a context with the cluster's address, its CA and `uz kube
    /// login`, which kubectl runs for a token when it needs one.
    Add {
        /// What to call it.
        name: String,
        /// The context to take the cluster from [default: NAME when it's
        /// there, else the current one].
        #[arg(long, value_name = "CONTEXT")]
        from: Option<String>,
        /// The kubeconfig to write [default: the first of KUBECONFIG, else
        /// ~/.kube/config].
        #[arg(long, value_name = "FILE")]
        kubeconfig: Option<PathBuf>,
        /// Take the place of a context that has a certificate, a key or a
        /// token of its own, which goes. Only once the new login gets in.
        #[arg(long)]
        replace: bool,
        /// The API, as `uz kube login` takes it.
        #[arg(long, value_name = "URL")]
        api: Option<String>,
        /// IAM, as `uz kube login` takes it.
        #[arg(long, value_name = "HOST")]
        iam_host: Option<String>,
    },
}

const EXAMPLES: &str = "\
Examples:
  uz kube context add core-login --from core   beside the context you have
  uz kube context add core --replace           in its place; the certificate goes";

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("Kubeconfig contexts that hold nothing secret");
        return ExitCode::SUCCESS;
    }
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(Cli::parse())));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz kube context: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let Command::Add {
        name,
        from,
        kubeconfig,
        replace,
        api,
        iam_host,
    } = cli.command;
    let file = match kubeconfig {
        Some(file) => file,
        None => login::local_kubeconfig()?,
    };
    let (from, server) = match from {
        Some(from) => {
            let server = Server::of(&from).await?;
            (from, server)
        }
        None => match Server::of(&name).await {
            Ok(server) => (name.clone(), server),
            Err(_) => {
                let from = current_context()?;
                let server = Server::of(&from).await?;
                (from, server)
            }
        },
    };
    let at = Where::find(
        api,
        iam_host,
        Some(login::CLIENT_ID.into()),
        Some(from.clone()),
    )?;
    let place = Place {
        api: at.api,
        iam: at.iam,
        cluster: match &server.logs_in {
            Some(cluster) => cluster.clone(),
            None => login::cluster_id(&from).await?,
        },
    };
    login::add_context(&file, &name, &server, &place, replace).await?;
    println!(
        "{name} in {} talks to {} and logs in with `uz kube login`",
        file.display(),
        server.url
    );
    Ok(())
}
