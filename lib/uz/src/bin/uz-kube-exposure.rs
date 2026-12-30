// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-kube-exposure`: `uz kube exposure`, see [`uz::kube::exposure`].

use anyhow::{Context, Result, bail};
use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;
use uz::configure::vars::{LoadOptions, Vars};
use uz::flag;
use uz::kube::cluster::current_context;
use uz::kube::exposure::{self, Targets};

/// What your cluster answers to someone on the internet.
///
/// Tries ports 25, 53, 80, 443, 465, 587, 993, 995 and 8443 on every
/// address of the cluster's edge, for every name it serves, and shows what
/// answers. The names come from the sites `uz kube sync` sets up and any
/// other Gateway on the edge, so there's no list to keep.
///
/// It has to run from outside. On a mesh member, a machine behind one or a
/// pod, more gets in than from the internet, so there it says so and fails.
/// When the cluster's API is open to the mesh only, let --targets write
/// the list on a mesh member and give it to --from outside: that needs no
/// config and no kubectl.
#[derive(Parser)]
#[command(name = "uz kube exposure", bin_name = "uz kube exposure", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT")]
    context: Option<String>,

    /// The user config file the sites' names are read from
    /// [default: ~/.config/uzcode/config.yaml].
    #[arg(long, value_name = "FILE", env = "UZ_CONFIGURE_CONFIG")]
    config: Option<PathBuf>,

    /// Print every port tried, as JSON (also UZ_EXPOSURE_JSON=1, or
    /// exposure_json: true under uz: in config.yaml).
    #[arg(long)]
    json: bool,

    /// Only print what would be tried, as JSON for --from; this runs on the
    /// mesh too (also UZ_EXPOSURE_TARGETS=1, or exposure_targets: true).
    #[arg(long, conflicts_with_all = ["json", "from"])]
    targets: bool,

    /// Try what this file from --targets says, without the cluster (also
    /// UZ_EXPOSURE_FROM, or exposure_from:).
    #[arg(long, value_name = "FILE")]
    from: Option<String>,
}

const EXAMPLES: &str = "\
Examples:
  uz kube exposure                              what answers from outside
  uz kube exposure --json                       the same for a program
  uz kube exposure --targets > targets.json     on the mesh: what to try
  uz kube exposure --from targets.json          outside: try it";

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("What the cluster answers to someone on the internet");
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(cli)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz kube exposure: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    // An option given here goes before a flag set in the environment or the
    // config.
    let given = cli.json || cli.from.is_some();
    if cli.targets || !given && flag::on(&[], "--exposure-targets") {
        let targets = load(cli.context, cli.config).await?;
        println!("{}", serde_json::to_string_pretty(&targets)?);
        return Ok(());
    }
    // Before anything is read: on the mesh the cluster would answer, and
    // the wrong table come out.
    if let Some(why) = exposure::not_outside() {
        bail!("{}", exposure::refusal(&why));
    }
    let targets = match flag::value(cli.from, "--exposure-from") {
        Some(file) => {
            let text = std::fs::read_to_string(&file).with_context(|| format!("reading {file}"))?;
            serde_json::from_str(&text).with_context(|| format!("reading {file}"))?
        }
        None => load(cli.context, cli.config).await?,
    };
    let report = exposure::probe(&targets).await?;
    if cli.json || flag::on(&[], "--exposure-json") {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", report.table());
    }
    Ok(())
}

async fn load(context: Option<String>, config: Option<PathBuf>) -> Result<Targets> {
    let context = context.map_or_else(current_context, Ok)?;
    let vars = Vars::load(LoadOptions {
        profile: None,
        extra: Vec::new(),
        roles_dir: None,
        config_file: config,
        overlay: vec!["kube".into(), context.clone()],
    })?;
    Targets::load(&context, &vars).await
}
