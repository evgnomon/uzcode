// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-kube-login`: `uz kube login`, see [`uz::kube::login`].

use anyhow::{Context, Result, bail};
use clap::Parser;
use std::process::ExitCode;
use uz::kube::cluster::current_context;
use uz::kube::login::{self, Place, Server};
use uz::work::Where;

/// kubectl on your machine, with no credential on its disk.
///
/// Your login at IAM and a key kept in this machine's keyring get you a
/// token good for 15 minutes, and it takes both: neither your mailbox nor a
/// copy of your disk is a way into the cluster. The browser opens once, then
/// again only after 30 days without use.
///
/// Run it by hand once on each machine, while kubectl still gets in there
/// some other way: it adds the machine, logs you in and tries the token.
/// `uz kube context add` then gives you a context that logs in this way, and
/// kubectl runs this command by itself.
#[derive(Parser)]
#[command(name = "uz kube login", bin_name = "uz kube login", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context of the cluster [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT")]
    context: Option<String>,

    /// The API the cluster's controllers are connected to [default: UZ_API,
    /// api: under uz: in config.yaml, else the cluster's console_host].
    #[arg(long, value_name = "URL")]
    api: Option<String>,

    /// IAM, where you log in [default: UZ_IAM_HOST, iam_host: under uz: in
    /// config.yaml, else the cluster's iam_host].
    #[arg(long, value_name = "HOST")]
    iam_host: Option<String>,

    /// The cluster's id, when you have more than one there.
    #[arg(long, value_name = "ID")]
    cluster: Option<String>,

    /// Which of the cluster's admins this machine is, when it has a few.
    #[arg(long, value_name = "ID")]
    admin: Option<String>,

    /// List the machines that may log in.
    #[arg(long, conflicts_with = "remove")]
    machines: bool,

    /// Take a machine off the list: it's out within 15 minutes.
    #[arg(long, value_name = "MACHINE")]
    remove: Option<String>,

    /// Print what the cluster has to know of this machine, as JSON, for
    /// `uz kube connect`.
    #[arg(long, hide = true, conflicts_with_all = ["machines", "remove"])]
    enrollment: bool,
}

const EXAMPLES: &str = "\
Examples:
  uz kube login                       add this machine, log in and try it
  uz kube login --machines            the machines that may log in
  uz kube login --remove old-laptop   shut one out";

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("Log kubectl in with no credential on disk");
        return ExitCode::SUCCESS;
    }
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(Cli::parse())));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz kube login: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let named = cli.context.clone();
    let context = || named.clone().map_or_else(current_context, Ok);
    if cli.machines {
        for m in login::machines(&context()?).await?.machines {
            println!("{}  ({})", m.name, m.admin);
        }
        return Ok(());
    }
    let mut place = place(cli.api, cli.iam_host, cli.context)?;
    place.cluster = cli.cluster.unwrap_or_default();
    if cli.enrollment {
        println!("{}", place.enrollment()?);
        return Ok(());
    }
    if let Some(name) = cli.remove {
        login::remove_machine(&context()?, &name).await?;
        if name == login::machine_name()? {
            place.forget()?;
        }
        println!("{name} gets no more tokens; its last one runs out within 15 minutes");
        return Ok(());
    }
    // kubectl asks: it says so in the environment, and reads stdout.
    if std::env::var_os("KUBERNETES_EXEC_INFO").is_some() {
        println!("{}", place.token().await?.credential()?);
        return Ok(());
    }

    let context = context()?;
    let server = Server::of(&context).await?;
    let machine = login::machine_name()?;
    // A context that logs in this way can't add the machine: kubectl would
    // ask for the very login that's to be made.
    if let Some(cluster) = &server.logs_in {
        place.cluster = cluster.clone();
    } else {
        place.cluster = login::cluster_id(&context)
            .await
            .with_context(|| format!("kubectl doesn't get in to {context} to add this machine"))?;
    }
    if server.logs_in.is_none() && place.enroll(&context, cli.admin.as_deref()).await? {
        println!("{context} knows {machine} now; its controllers take that in within a minute");
    }
    let token = place.token_soon().await?;
    let (who, nodes) = server.check(&token).await?;
    if nodes == 0 {
        bail!("logged in as {who}, who sees no nodes");
    }
    println!("{machine} is logged in to {context} as {who}: {nodes} nodes answer to it");
    Ok(())
}

fn place(api: Option<String>, iam: Option<String>, context: Option<String>) -> Result<Place> {
    let at = Where::find(api, iam, Some(login::CLIENT_ID.into()), context)?;
    Ok(Place {
        api: at.api,
        iam: at.iam,
        cluster: String::new(),
    })
}
