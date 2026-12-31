// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-kube-sync`: `uz kube sync`, configure the Kubernetes cluster
//! kubectl points at, as a native, parallel task graph.

use anyhow::{Result, bail};
use clap::Parser;
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use uz::configure::engine::Selection;
use uz::configure::vars::LoadOptions;
use uz::configure::{self, Options};
use uz::kube::{self, Cluster};

/// Configure the Kubernetes cluster kubectl points at.
///
/// `uz sync` for a cluster: the same tags, check mode, listing and
/// parallelism, but every task works on the cluster behind kubectl's
/// current context (or --context) with kubectl and helm. Nothing is
/// changed before you confirm which cluster that is.
#[derive(Parser)]
#[command(name = "uz kube sync", bin_name = "uz kube sync", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context to configure [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT")]
    context: Option<String>,

    /// Don't ask before changing the cluster.
    #[arg(short, long)]
    yes: bool,

    /// Only run tasks with one of these tags (comma separated or repeated).
    #[arg(short, long, value_name = "TAGS", value_delimiter = ',')]
    tags: Vec<String>,

    /// Leave out tasks with one of these tags.
    #[arg(short = 's', long, value_name = "TAGS", value_delimiter = ',')]
    skip_tags: Vec<String>,

    /// Also run whatever the selected tasks run after.
    #[arg(short = 'd', long)]
    with_deps: bool,

    /// How many tasks may run at the same time.
    #[arg(short, long, value_name = "N", default_value_t = 4)]
    jobs: usize,

    /// Set a variable, e.g. -e hcloud_primary_location=fsn1 (repeatable);
    /// it wins over the user config.
    #[arg(short = 'e', long = "extra-var", value_name = "KEY=VALUE")]
    extra_vars: Vec<String>,

    /// Report what would change without changing anything.
    #[arg(short = 'C', long)]
    check: bool,

    /// Stop starting new tasks after the first failure.
    #[arg(short = 'x', long)]
    fail_fast: bool,

    /// List the selected tasks with their tags and dependencies, then exit.
    #[arg(short, long)]
    list: bool,

    /// List every tag with the number of tasks carrying it, then exit.
    #[arg(long)]
    list_tags: bool,

    /// Print the selected task graph in Graphviz DOT format, then exit.
    #[arg(long)]
    graph: bool,

    /// Stream the output of every command.
    #[arg(short, long)]
    verbose: bool,

    /// The user config file the roles read their variables from: its top
    /// level, then `kube.<context>` over it
    /// [default: ~/src/github.com/<user>/config/config.yaml].
    #[arg(long, value_name = "FILE", env = "UZ_CONFIGURE_CONFIG")]
    config: Option<PathBuf>,

    /// Never color the output.
    #[arg(long, env = "NO_COLOR", value_parser = clap::builder::FalseyValueParser::new())]
    no_color: bool,
}

const EXAMPLES: &str = "\
Examples:
  uz kube sync -C                    show the plan and what would change
  uz kube sync                       configure the current context
  uz kube sync --context prod -t hcloud_csi
  uz kube sync -C -t control_plane   prove nobody on the internet reaches the
                                     API, the kubelets or etcd
  uz kube sync -C -t isolation       prove the workspaces, CI jobs and the
                                     internet reach no node
  uz kube sync -C -t ha              prove replacing any one node leaves
                                     every workload with two copies served
  uz kube sync -t forgejo -e forgejo_host=git.example.com
                                     try a setting once before keeping it

What a cluster gets comes from your user config, so plain
`uz kube sync` keeps it all in shape. Settings for every cluster sit
at the top level, settings for one under kube.<context>, and -e wins over
both:

  kube:
    cp-1:
      forgejo_host: git.example.com        Forgejo on a Hetzner Volume
      registry_host: registry.example.com  a private container registry
      rustfs_host: s3.example.com          S3 object storage on a Hetzner Volume
      mail_host: mail.example.com          Stalwart mail on a Hetzner Volume
      obs_enabled: true                    metrics, logs and alerts
      console_host: console.example.com    the console, the API and their Postgres
      iam_host: iam.example.com            the cluster's own IAM, where the
                                           console's people log in
      iam_owner: ada@example.com           made IAM's owner once they sign up
      vaultwarden_host: vault.example.com  a password vault for the Bitwarden
                                           apps, after `uz kube vault apply`
      vaultwarden_owner: ada@example.com   who makes its organizations
      vault_sync_namespaces: [my-app]      where the vault's `core` items
                                           become Secrets by themselves

A site that is only pages needs none of that: label a namespace
uzcode.ai/static-site=true, say its host and image in the ConfigMap `site`
there, and `-t static_site` puts it on the internet.

`-t smoke` makes a 10Gi test volume (-t failover moves it, -t smoke-clean
deletes it).

Node locations come from the Hetzner Cloud API, with HCLOUD_TOKEN (or
hetzner.prod in your secrets, as for uz vm); the cluster keeps the token in
kube-system/hcloud, so later runs need neither.";

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("configure the Kubernetes cluster kubectl points at");
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let read_only = cli.check || cli.list || cli.list_tags || cli.graph;
    let ask = !read_only && !cli.yes;
    let context = match cli.context.map_or_else(kube::cluster::current_context, Ok) {
        Ok(context) => context,
        Err(err) => {
            eprintln!("uz kube sync: {err:#}");
            return ExitCode::FAILURE;
        }
    };
    let opts = Options {
        selection: Selection {
            tags: cli.tags,
            skip_tags: cli.skip_tags,
            with_deps: cli.with_deps,
        },
        jobs: cli.jobs.max(1),
        check: cli.check,
        fail_fast: cli.fail_fast,
        verbose: cli.verbose,
        color: !cli.no_color && std::io::stderr().is_terminal(),
        list: cli.list,
        list_tags: cli.list_tags,
        graph: cli.graph,
        load: LoadOptions {
            profile: None,
            extra: cli.extra_vars,
            roles_dir: None,
            config_file: cli.config,
            overlay: vec!["kube".into(), context.clone()],
        },
    };
    let result = configure::run_with(opts, "uz kube sync", |vars| {
        let cluster = Arc::new(Cluster::load(Some(&context))?);
        if ask {
            confirm(&cluster)?;
        }
        let target = format!("context {}", cluster.context);
        Ok((kube::plan(&cluster, vars)?, target))
    });
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("uz kube sync: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// Makes sure the cluster is the one meant before anything changes on it.
fn confirm(cluster: &Cluster) -> Result<()> {
    let what = format!(
        "context {} at {} ({} nodes)",
        cluster.context,
        cluster.server,
        cluster.nodes.len()
    );
    if !std::io::stdin().is_terminal() {
        bail!("not asking without a terminal: pass --yes to configure {what}");
    }
    eprint!("Configure {what}? Try -C first to see what changes. [y/N] ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    if !matches!(answer.trim(), "y" | "Y" | "yes") {
        bail!("nothing changed");
    }
    Ok(())
}
