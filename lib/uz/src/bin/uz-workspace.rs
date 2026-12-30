// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-workspace`: `uz workspace` and `uz ws`, see [`uz::workspace`].

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use uz::configure::vars::{LoadOptions, Vars};
use uz::kube::cluster::{Node, ZONE_LABEL, current_context, parse_nodes};
use uz::kube::remote::{kubectl, kubectl_json, kubectl_stdin, pull_secret};
use uz::kube::{probe, var};
use uz::workspace::{self as ws, NAMESPACE, PULL_SECRET, Spec};

/// A dev container of your own on your cluster.
///
/// `up` starts a Debian trixie workspace with your SSH keys and a home
/// that stays; `ssh` gets you in, and `settings` shows how to open it in
/// VS Code. It only needs kubectl to reach the cluster: SSH goes through
/// kubectl exec, nothing is exposed. Once the nodes have gVisor, the
/// workspace runs on its kernel, not the node's.
#[derive(Parser)]
#[command(name = "uz workspace", bin_name = "uz workspace", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT", global = true)]
    context: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make a workspace, or update it and start it again.
    Up {
        /// The workspace [default: dev].
        #[arg(default_value = "dev")]
        name: String,
        /// The image [default: workspace_image, else uzcode-base:latest
        /// on registry_host, else uzcode_image, the released one].
        #[arg(long)]
        image: Option<String>,
        /// The home volume's size, when it is made [default:
        /// workspace_size, else 20Gi].
        #[arg(long)]
        size: Option<String>,
        /// The home volume's storage class, when it is made [default:
        /// workspace_storage_class, else the cluster's default].
        #[arg(long)]
        class: Option<String>,
        /// CPUs to reserve, e.g. 2 or 500m.
        #[arg(long)]
        cpu: Option<String>,
        /// Memory to reserve, e.g. 4Gi.
        #[arg(long)]
        memory: Option<String>,
        /// A public key to let in (repeatable) [default: ~/.ssh/*.pub].
        #[arg(long, value_name = "FILE")]
        key: Vec<PathBuf>,
        /// The user in the workspace [default: you, $USER].
        #[arg(long, value_name = "NAME")]
        user: Option<String>,
        /// Run uz --drive --silent in it: it takes approved work packages
        /// from the board (`uz work`), which shows it under the
        /// workspace's name. Make as many as you like. Their keys are the
        /// Secret workspace/drive, which vault-sync makes from the item
        /// `drive` in the vault; the rest, like the model, is the ConfigMap
        /// workspace/drive. It reaches the controllers' API, so with a
        /// kubeconfig in that Secret it works on the cluster. Without the
        /// flag, one that drove stops driving.
        #[arg(long)]
        drive: bool,
        /// Set a variable, e.g. -e registry_host=registry.example.com.
        #[arg(short = 'e', long = "extra-var", value_name = "KEY=VALUE")]
        extra_vars: Vec<String>,
        /// The user config, as for `uz kube sync`.
        #[arg(long, value_name = "FILE", env = "UZ_CONFIGURE_CONFIG")]
        config: Option<PathBuf>,
    },
    /// The workspaces and whether they run.
    Ls,
    /// The cluster's own registry, registry_host, that `up` pulls from
    /// and `make -C lib/base push` pushes to.
    Registry {
        /// Set a variable, e.g. -e registry_host=registry.example.com.
        #[arg(short = 'e', long = "extra-var", value_name = "KEY=VALUE")]
        extra_vars: Vec<String>,
        /// The user config, as for `uz kube sync`.
        #[arg(long, value_name = "FILE", env = "UZ_CONFIGURE_CONFIG")]
        config: Option<PathBuf>,
    },
    /// A shell in a workspace, or a command (after --).
    Ssh {
        #[arg(default_value = "dev")]
        name: String,
        /// The user to log in as [default: you, $USER].
        #[arg(long, value_name = "NAME")]
        user: Option<String>,
        /// More for ssh, e.g. `-- -L 8080:localhost:8080` or `-- make test`.
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// How to reach a workspace with ssh and VS Code.
    Settings {
        #[arg(default_value = "dev")]
        name: String,
        /// The user to log in as [default: you, $USER].
        #[arg(long, value_name = "NAME")]
        user: Option<String>,
        /// Only the ~/.ssh/config entry.
        #[arg(long)]
        ssh_config: bool,
    },
    /// Prove the workspaces can't reach the nodes.
    ///
    /// A probe pod on each workspace node tries every node's ports, the metadata address and
    /// the cluster's Services and finds them closed, and the internet and
    /// the edge open; and no workspace pod holds a token or anything of
    /// its node, or goes without the NetworkPolicy.
    Check {
        /// Set a variable, e.g. -e forgejo_ssh_port=2222.
        #[arg(short = 'e', long = "extra-var", value_name = "KEY=VALUE")]
        extra_vars: Vec<String>,
        /// The user config, as for `uz kube sync`.
        #[arg(long, value_name = "FILE", env = "UZ_CONFIGURE_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Stop a workspace; its home stays.
    Stop {
        #[arg(default_value = "dev")]
        name: String,
    },
    /// Start a stopped workspace.
    Start {
        #[arg(default_value = "dev")]
        name: String,
    },
    /// Remove a workspace, its home too with --purge.
    Down {
        name: String,
        /// Delete the home volume and everything on it.
        #[arg(long)]
        purge: bool,
    },
    /// The ssh ProxyCommand: stdin and stdout to the workspace's sshd.
    #[command(hide = true)]
    Proxy { name: String },
}

const EXAMPLES: &str = "\
Examples:
  uz ws up                      a workspace called dev, as you, with your ~/.ssh keys
  uz ws up ada --cpu 4 --memory 8Gi --size 50Gi
  uz ws up dev-1 --drive        one that takes work packages from the board
  ssh dev                       a shell in it (uz ws ssh works, too)
  uz ws ssh -- -L 3000:localhost:3000   with a port brought home
  uz forward ws/dev             every port that listens in it, as it opens
  uz ws settings                ssh and VS Code, step by step
  uz ws check                   prove the workspaces can't reach the nodes
  uz ws stop                    stop it; /home stays for next time
  uz ws down dev --purge        remove it with its home

`uz ws` is short for `uz workspace`. The image is lib/base; push your
own build with `make -C lib/base push`.";

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("a dev container of your own on your cluster, over SSH");
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(cli)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz workspace: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let context = match cli.context {
        Some(c) => c,
        None => current_context()?,
    };
    let name = match &cli.command {
        Command::Up { name, .. }
        | Command::Ssh { name, .. }
        | Command::Settings { name, .. }
        | Command::Stop { name }
        | Command::Start { name }
        | Command::Down { name, .. }
        | Command::Proxy { name } => Some(name.as_str()),
        Command::Ls | Command::Registry { .. } | Command::Check { .. } => None,
    };
    if let Some(name) = name {
        ws::check_name(name)?;
    }
    match cli.command {
        Command::Up {
            name,
            image,
            size,
            class,
            cpu,
            memory,
            key,
            user,
            drive,
            extra_vars,
            config,
        } => {
            // Before anything is made: what's missing for it is said here.
            let drive = match drive {
                true => Some(find_drive(&context).await?),
                false => None,
            };
            let vars = load_vars(&context, extra_vars, config)?;
            let registry = registry_host(&vars)?;
            let image = match (image.or(var(&vars, "workspace_image")?), &registry) {
                (Some(image), _) => image,
                (None, Some(r)) => format!("{r}/uzcode-base:latest"),
                (None, None) => uz::endpoints::get()?.image,
            };
            let pull_from = registry.filter(|r| image.starts_with(&format!("{r}/")));
            let nodes = nodes(&context).await?;
            let mut policies = vec![ws::network_policy(
                &nodes,
                &ws::edge_ports(var(&vars, "forgejo_ssh_port")?),
            )];
            if drive.is_some() {
                policies.extend(ws::drive_policy(&nodes));
            }
            let spec = Spec {
                user: ws::local_user(&vars.home, user)?,
                pull_secret: pull_from.is_some(),
                image,
                size: size
                    .or(var(&vars, "workspace_size")?)
                    .unwrap_or_else(|| "20Gi".into()),
                class: class.or(var(&vars, "workspace_storage_class")?),
                cpu,
                memory,
                zoned: nodes.iter().any(|n| n.label(ZONE_LABEL) == Some(ws::ZONE)),
                runtime_class: ws::runtime_class(&nodes),
                name,
            };
            if let Some(note) = ws::runc_note(&nodes) {
                eprintln!("{note}");
            }
            if drive.is_some() && !spec.zoned {
                eprintln!(
                    "{context} has no workspace zone, so {} has its keys on a node it shares with \
                     other pods; `uz kube enable HOST --zone workspace` gives workspaces their own",
                    spec.name
                );
            }
            let keys = ws::authorized_keys(&vars.home, &key)?;
            up(
                &context,
                &spec,
                &keys,
                &policies,
                pull_from.as_deref(),
                drive.as_ref(),
            )
            .await?;
            write_ssh_config(&vars.home, &context, &spec.name, &spec.user.name)
        }
        Command::Ls => ls(&context).await,
        Command::Registry { extra_vars, config } => {
            let vars = load_vars(&context, extra_vars, config)?;
            match registry_host(&vars)? {
                Some(r) => {
                    println!("{r}");
                    Ok(())
                }
                None => bail!(
                    "no registry_host for {context}: set it under kube: {context}: in \
                     ~/.config/uzcode/kube.yaml, or pass -e registry_host=HOST"
                ),
            }
        }
        Command::Check { extra_vars, config } => {
            let vars = load_vars(&context, extra_vars, config)?;
            check(&context, &ws::edge_ports(var(&vars, "forgejo_ssh_port")?)).await
        }
        Command::Ssh { name, user, args } => {
            let user = ws::local_user(&home()?, user)?;
            ssh(&context, &name, &user.name, &args)
        }
        Command::Settings {
            name,
            user,
            ssh_config,
        } => {
            let user = ws::local_user(&home()?, user)?;
            let proxy = ws::proxy_command(&exe()?, &context, &name);
            if ssh_config {
                print!("{}", ws::ssh_config(&name, &user.name, &proxy));
            } else {
                print!("{}", ws::settings(&name, &user.name, &context, &proxy));
            }
            Ok(())
        }
        Command::Stop { name } => {
            scale(&context, &name, 0).await?;
            println!("{name} stopped; `uz ws start {name}` brings it back with its home");
            Ok(())
        }
        Command::Start { name } => {
            // On the kernel its nodes give it now: one stopped from before
            // they had gVisor would be refused on runc (#238).
            let deployment = format!("deployment/{}", ws::object(&name));
            let found = kubectl_json(&context, &["-n", NAMESPACE, "get", &deployment])
                .await
                .with_context(|| format!("no workspace {name}? `uz ws ls` lists them"))?;
            let class = ws::runtime_class(&nodes(&context).await?);
            if let Some(patch) = ws::start_patch(&found, class.as_deref()) {
                let patch = patch.to_string();
                kubectl(
                    &context,
                    &[
                        "-n",
                        NAMESPACE,
                        "patch",
                        &deployment,
                        "--type",
                        "merge",
                        "-p",
                        &patch,
                    ],
                )
                .await?;
            }
            scale(&context, &name, 1).await?;
            ready(&context, &name).await?;
            println!("{name} is running: ssh {name}");
            Ok(())
        }
        Command::Down { name, purge } => down(&context, &name, purge).await,
        Command::Proxy { name } => proxy(&context, &name).await,
    }
}

/// What a workspace drives with, once the Secret with its keys and the
/// ConfigMap with the rest are there.
async fn find_drive(context: &str) -> Result<ws::Drive> {
    let secret = find(context, "secret").await?;
    if let Some(why) = ws::drive_problem(secret.as_ref()) {
        bail!("{why}");
    }
    let config = ws::DriveConfig::read(find(context, "configmap").await?.as_ref())?;
    ws::Drive::find(context, config)
}

/// The object of `kind` drive has in the workspaces' namespace, if it's there.
async fn find(context: &str, kind: &str) -> Result<Option<Value>> {
    let args = ["-n", NAMESPACE, "get", kind, ws::DRIVE_SECRET];
    let found = kubectl(
        context,
        &[&args[..], &["--ignore-not-found", "-o", "json"]].concat(),
    )
    .await?;
    Ok(match found.trim() {
        "" => None,
        json => Some(serde_json::from_str(json)?),
    })
}

/// The user config for `context`, as `uz kube sync` reads it.
fn load_vars(context: &str, extra: Vec<String>, config: Option<PathBuf>) -> Result<Vars> {
    Vars::load(LoadOptions {
        profile: None,
        extra,
        roles_dir: None,
        config_file: config,
        overlay: vec!["kube".into(), context.to_string()],
    })
}

/// `registry_host`, the cluster's own registry, when it has one.
fn registry_host(vars: &Vars) -> Result<Option<String>> {
    Ok(var::<String>(vars, "registry_host")?
        .map(|r| r.trim().trim_end_matches('.').to_lowercase())
        .filter(|r| !r.is_empty()))
}

/// This program, for the ProxyCommand.
fn exe() -> Result<String> {
    let exe = std::env::current_exe().context("finding uz-workspace")?;
    Ok(exe.to_string_lossy().into_owned())
}

/// The cluster's nodes: where the workspace zone is, and the addresses
/// the workspaces' NetworkPolicy keeps them from.
async fn nodes(context: &str) -> Result<Vec<Node>> {
    let json = kubectl(context, &["get", "nodes", "-o", "json"]).await?;
    parse_nodes(&json).context("reading the cluster's nodes")
}

async fn up(
    context: &str,
    spec: &Spec,
    keys: &str,
    policies: &[Value],
    pull_from: Option<&str>,
    drive: Option<&ws::Drive>,
) -> Result<()> {
    let obj = ws::object(&spec.name);
    // The namespace and its policies before any pod starts in it.
    let mut first = vec![ws::namespace(spec.runtime_class.as_deref())];
    first.extend_from_slice(policies);
    first.push(uz::kube::roles::tokens::no_token_account(NAMESPACE));
    let list = json!({"apiVersion": "v1", "kind": "List", "items": first});
    kubectl_stdin(context, &["apply", "-f", "-"], &list.to_string()).await?;
    if let Some(registry) = pull_from {
        pull_secret(context, NAMESPACE, PULL_SECRET, registry).await?;
    }
    let have = kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
            "get",
            "pvc",
            &obj,
            "--ignore-not-found",
            "-o",
            "name",
        ],
    )
    .await?;
    if have.trim().is_empty() {
        let claim = ws::claim(spec).to_string();
        kubectl_stdin(context, &["create", "-f", "-"], &claim).await?;
    }
    let mut objects = ws::manifests(spec, keys);
    if let Some(drive) = drive {
        drive.add_to(&spec.name, &mut objects);
    }
    let list = json!({"apiVersion": "v1", "kind": "List", "items": objects});
    kubectl_stdin(context, &["apply", "-f", "-"], &list.to_string()).await?;
    // An `up` on a stopped workspace starts it, too.
    scale(context, &spec.name, 1).await?;
    let kernel = match &spec.runtime_class {
        Some(class) => format!(", on {class}"),
        None => String::new(),
    };
    eprintln!(
        "waiting for {} ({}{kernel}) on {context}...",
        spec.name, spec.image
    );
    ready(context, &spec.name).await?;
    println!(
        "{name} is running.\n  ssh {name}              a shell in it\n  uz ws settings {name}   ssh config and VS Code",
        name = spec.name
    );
    if drive.is_some() {
        println!(
            "It takes work packages from the board as {name}; what it's doing:\n  \
             uz ws ssh {name} -- tail -f .local/state/uzcode/drive.log",
            name = spec.name
        );
    }
    Ok(())
}

/// Puts the workspace's entry in `~/.ssh/config.d`, so `ssh <name>` and
/// VS Code find it, and says so when `~/.ssh/config` doesn't read it.
fn write_ssh_config(home: &Path, context: &str, name: &str, user: &str) -> Result<()> {
    let path = ws::ssh_config_path(home, name);
    let entry = ws::ssh_config(name, user, &ws::proxy_command(&exe()?, context, name));
    let dir = path.parent().context("no ~/.ssh/config.d")?;
    std::fs::create_dir_all(dir).with_context(|| format!("making {}", dir.display()))?;
    std::fs::write(&path, entry).with_context(|| format!("writing {}", path.display()))?;
    let config = home.join(".ssh/config");
    let text = std::fs::read_to_string(&config).unwrap_or_default();
    if !ws::includes_config_d(&text) {
        eprintln!(
            "{} has the ssh entry; add `Include config.d/*` at the top of {} for `ssh {name}`",
            path.display(),
            config.display()
        );
    }
    Ok(())
}

fn home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")
}

async fn scale(context: &str, name: &str, replicas: u32) -> Result<()> {
    kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
            "scale",
            &format!("deployment/{}", ws::object(name)),
            &format!("--replicas={replicas}"),
        ],
    )
    .await
    .with_context(|| format!("no workspace {name}? `uz ws ls` lists them"))?;
    Ok(())
}

/// Waits for the workspace's pod to take connections.
async fn ready(context: &str, name: &str) -> Result<()> {
    kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
            "rollout",
            "status",
            &format!("deployment/{}", ws::object(name)),
            "--timeout=5m",
        ],
    )
    .await
    .with_context(|| {
        format!(
            "{name} did not come up; `kubectl -n {NAMESPACE} describe pod -l {}={name}` says why",
            ws::LABEL
        )
    })?;
    Ok(())
}

/// `uz ws check`: the audit of the workspace pods, then the probe from
/// each workspace node.
async fn check(context: &str, edge_ports: &[u16]) -> Result<()> {
    let Some((image, pulls)) = probe::workload_image(context, NAMESPACE).await? else {
        bail!("no workspaces on {context} to check; `uz ws up` makes one");
    };
    let (pods, mut problems) = probe::audit(context, &[NAMESPACE]).await?;
    println!("{pods} workspace pod(s) checked for a token, host access and the NetworkPolicy");
    let nodes = nodes(context).await?;
    let services = kubectl_json(context, &["get", "services", "-A"]).await?;
    eprintln!("probing every node, the metadata address and the Services from the workspaces...");
    let reports = probe::probe_zone(
        context,
        NAMESPACE,
        ws::ZONE,
        &nodes,
        &services,
        edge_ports,
        &image,
        &pulls,
    )
    .await?;
    for r in reports {
        println!("from {}: {} probe(s)", r.from, r.probed);
        problems.extend(
            r.problems
                .into_iter()
                .map(|p| format!("from {}: {p}", r.from)),
        );
    }
    if !problems.is_empty() {
        bail!(
            "the workspaces aren't kept away from the nodes:\n- {}",
            problems.join("\n- ")
        );
    }
    println!(
        "the workspaces reach the internet and the edge, and no node, Service or metadata address"
    );
    Ok(())
}

async fn ls(context: &str) -> Result<()> {
    let list = kubectl_json(context, &["-n", NAMESPACE, "get", "deployments"]).await?;
    let rows = ws::rows(&list);
    if rows.is_empty() {
        println!("no workspaces on {context}; `uz ws up` makes one");
        return Ok(());
    }
    let width = rows.iter().map(|r| r.name.len()).max().unwrap_or(0);
    for r in &rows {
        let drives = if r.drives { "  drives" } else { "" };
        println!("{:width$}  {:8}  {}{drives}", r.name, r.state, r.image);
    }
    Ok(())
}

/// Replaces this process with ssh to the workspace.
fn ssh(context: &str, name: &str, user: &str, args: &[String]) -> Result<()> {
    let proxy = ws::proxy_command(&exe()?, context, name);
    let err = std::process::Command::new("ssh")
        .args(["-o", &format!("ProxyCommand={proxy}")])
        .args(["-o", "StrictHostKeyChecking=accept-new"])
        .args(["-o", "LogLevel=ERROR"])
        .args(["-o", "ServerAliveInterval=30"])
        .args(["-l", user])
        // The host first: ssh takes options after it too, and what
        // follows the options is the command (`-- -L 8080:... make test`).
        .arg(ws::host_alias(name))
        .args(args)
        .exec();
    bail!("running ssh: {err}")
}

async fn down(context: &str, name: &str, purge: bool) -> Result<()> {
    let obj = ws::object(name);
    let mut kinds = String::from("deployment,service,configmap");
    if purge {
        kinds += ",persistentvolumeclaim";
    }
    kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
            "delete",
            &kinds,
            &obj,
            "--ignore-not-found",
            "--wait",
        ],
    )
    .await?;
    let entry = ws::ssh_config_path(&home()?, name);
    match std::fs::remove_file(&entry) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
            eprintln!("could not remove {}: {err}", entry.display())
        }
        _ => {}
    }
    if purge {
        println!("{name} and its home are gone");
    } else {
        println!(
            "{name} is gone; its home stays in pvc/{obj} for the next `uz ws up {name}` (--purge deletes it)"
        );
    }
    Ok(())
}

/// What ssh runs as its ProxyCommand: `kubectl exec` of sshd in inetd
/// mode in the workspace, on this process's stdin and stdout. Not a
/// port-forward, which doesn't reach a workspace on gVisor's network stack
/// (#239); this works on runc the same.
async fn proxy(context: &str, name: &str) -> Result<()> {
    let obj = ws::object(name);
    let deploy = kubectl_json(context, &["-n", NAMESPACE, "get", "deployment", &obj])
        .await
        .with_context(|| format!("no workspace {name} on {context}; `uz ws up {name}` makes it"))?;
    if deploy["spec"]["replicas"].as_u64() == Some(0) {
        bail!("{name} is stopped; `uz ws start {name}` starts it");
    }
    ready(context, name).await?;
    let err = std::process::Command::new("kubectl")
        .args(ws::exec_args(context, name, &ws::SSHD_INETD))
        .exec();
    bail!("running kubectl: {err}")
}
