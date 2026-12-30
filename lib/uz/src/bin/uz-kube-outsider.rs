// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-kube-outsider`: `uz kube outsider`, see [`uz::kube::outsider`].

use clap::Parser;
use std::process::ExitCode;
use uz::kube::cluster::current_context;
use uz::kube::outsider::{self, Part};

/// Prove that no outsider starts a pod on the cluster, by trying it.
///
/// An outsider is anyone the cluster's owner didn't let in: a customer,
/// someone who signed up, whoever opens a pull request. This makes such an
/// account and asks for a pod in the three places that make one for
/// somebody: the API server, the console (a workspace on this cluster) and
/// CI (a pull request from a fork, with a workflow of its own). Each has to
/// say no, and a push by someone who may write to the repository has to run
/// its job all the same.
///
/// It takes a few minutes. The accounts, the repository and the pool it
/// makes are throwaway ones, removed in the end; no real one is touched.
#[derive(Parser)]
#[command(name = "uz kube outsider", bin_name = "uz kube outsider", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT")]
    context: Option<String>,

    /// What to try [default: all of it].
    #[arg(value_name = "PART")]
    parts: Vec<Part>,
}

const EXAMPLES: &str = "\
Examples:
  uz kube outsider              the API server, the console and CI
  uz kube outsider ci           only CI: a fork's pull request, and an insider's push
  uz kube outsider api console  the other two, in under a minute

Everything it makes is named outsider-check-... What a run that was cut off
left behind goes with the next one.";

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("Prove that no outsider starts a pod on the cluster");
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| {
            rt.block_on(async {
                let context = cli.context.map_or_else(current_context, Ok)?;
                let parts = if cli.parts.is_empty() {
                    vec![Part::Api, Part::Console, Part::Ci]
                } else {
                    cli.parts
                };
                outsider::run(&context, &parts).await
            })
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz kube outsider: {err:#}");
            ExitCode::FAILURE
        }
    }
}
