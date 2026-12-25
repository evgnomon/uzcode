// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-ci`: `uz ci`, see [`uz::ci`].

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use uz::ci::forgejo::Forgejo;
use uz::ci::{
    self, BOT, CACHE_BUCKET, CACHE_DAYS, CONTROLLER, IMAGE_NAME, MANAGED_BY, NAMESPACE, POLICY,
    POOL_LABEL, POOLS_CONFIG, PULL_SECRET, Pool, Pools, SYSTEM_NAMESPACE, Setup, TOKEN_SECRET,
    ZONE,
};
use uz::configure::vars::{LoadOptions, Vars};
use uz::flag;
use uz::fs::{self, Store};
use uz::kube::cluster::{Node, ZONE_LABEL, current_context, parse_nodes};
use uz::kube::remote::{
    Forward, kubectl, kubectl_json, kubectl_stdin, port_forward, pull_secret, put_secret,
};
use uz::kube::roles::rustfs;
use uz::kube::{probe, var};
use uz::password::{self, Charset};
use uz::workspace::edge_ports;

/// Forgejo Actions on your own cluster, one throwaway pod per job.
///
/// `enable` puts a small controller in `ci-system`. It asks Forgejo for the
/// jobs waiting in each pool's organization or repository, registers an
/// ephemeral runner for each and runs the job in a pod of its own in `ci`,
/// on the ci zone's nodes, with no token, no way to the nodes and nothing
/// of the cluster in reach. The pod and its runner go when the job is done.
#[derive(Parser)]
#[command(name = "uz ci", bin_name = "uz ci", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT", global = true)]
    context: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Args)]
struct VarArgs {
    /// Set a variable, e.g. -e forgejo_host=git.example.com.
    #[arg(short = 'e', long = "extra-var", value_name = "KEY=VALUE")]
    extra_vars: Vec<String>,
    /// The user config, as for `uz kube sync`.
    #[arg(long, value_name = "FILE", env = "UZ_CONFIGURE_CONFIG")]
    config: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Set up the namespaces, the controller and the zone's policies, and
    /// deliver the pools.
    ///
    /// The controller acts as a Forgejo account of its own, uz-ci, a site
    /// admin, made the first time with a token only the controller holds.
    Enable {
        /// The controller's image [default: ci_image, else uzcode-ci:latest
        /// on registry_host; `make -C lib/uz ci-push` puts it there].
        #[arg(long)]
        image: Option<String>,
        #[command(flatten)]
        vars: VarArgs,
    },
    /// Add a pool of runners, or change one, and deliver it.
    Up {
        /// The pool, e.g. the organization it serves.
        pool: String,
        /// The organization (ORG) or repository (OWNER/REPO) whose jobs it
        /// runs [default: the pool's name, when it is new].
        #[arg(long)]
        scope: Option<String>,
        /// A runs-on label and the image its jobs run in, NAME=IMAGE
        /// (repeatable) [default: debian=uzcode-base:latest on
        /// registry_host].
        #[arg(long, value_name = "NAME=IMAGE")]
        label: Vec<String>,
        /// Jobs at the same time [default: 2].
        #[arg(long)]
        max: Option<u32>,
        /// CPUs each job reserves, e.g. 2 or 500m.
        #[arg(long)]
        cpu: Option<String>,
        /// Memory each job reserves and may use, e.g. 4Gi.
        #[arg(long)]
        memory: Option<String>,
        /// How long a job may take, e.g. 90m [default: 3h].
        #[arg(long)]
        timeout: Option<String>,
        /// Give the jobs a compile cache shared by the pool, true or false:
        /// sccache's settings and a key to the pool's own prefix of the
        /// ci-cache bucket on the cluster's RustFS, in their environment
        /// [default: false].
        #[arg(long, value_name = "BOOL")]
        cache: Option<bool>,
        #[command(flatten)]
        vars: VarArgs,
    },
    /// The pools, and the jobs running now.
    Ls,
    /// What a job's runner says: the job's id or its pod.
    Logs {
        job: String,
        /// Keep following.
        #[arg(short, long)]
        follow: bool,
    },
    /// Remove a pool, its running jobs and its runner registrations.
    Down {
        pool: String,
        #[command(flatten)]
        vars: VarArgs,
    },
    /// Deliver the pools from the user config, and the jobs' policy for
    /// the nodes the cluster has now.
    Apply {
        #[command(flatten)]
        vars: VarArgs,
    },
    /// Take in the pools the cluster has, into the user config.
    Save,
    /// Prove the jobs can't reach the nodes.
    ///
    /// A probe pod on each ci node, in a pool's image and treated like a
    /// job, tries every node's ports, the metadata address and the
    /// cluster's Services and finds them closed, and the internet and the
    /// edge open; and no job pod holds a token or anything of its node, or
    /// goes without the NetworkPolicy.
    Check {
        #[command(flatten)]
        vars: VarArgs,
    },
    /// Remove the controller, the jobs and their runners; with --purge
    /// also the token, the uz-ci account and ci-system.
    Disable {
        /// Remove the token, the uz-ci account and the ci-system namespace.
        #[arg(long)]
        purge: bool,
        #[command(flatten)]
        vars: VarArgs,
    },
    /// The controller, as it runs in the cluster.
    #[command(hide = true)]
    Serve,
    /// Copies the runner and the CA bundle out of the controller's image
    /// into a directory, for a job pod.
    #[command(hide = true)]
    CopyRunner { dir: PathBuf },
}

const EXAMPLES: &str = "\
Examples:
  make -C lib/uz ci-push            build the controller's image, push it to registry_host
  uz ci enable                      the controller, the namespaces and policies
  uz ci up uzcode                   a pool for the uzcode organization's jobs
  uz ci up ci-test --scope uzcode/ci-test --label debian=debian:trixie --max 1
  uz ci up uzcode --max 4 --cpu 2 --memory 4Gi --timeout 90m
  uz ci up uzcode --cache true      a compile cache (sccache on RustFS) for its jobs
  uz ci up uzcode --label debian=R/uzcode-base:latest --label build=R/uzcode-build:latest
                                    two labels; --label replaces them all
  uz ci ls                          the pools, and the jobs running now
  uz ci logs 301 -f                 follow job 301's runner
  uz ci check                       prove the jobs can't reach the nodes
  uz ci down ci-test                remove a pool
  uz ci save                        take in the pools the cluster has
  uz ci disable --purge             remove it all, the uz-ci account too

The pools live in ~/.config/uzcode/kube/<context>/ci.yaml. A workflow
picks a pool's image with `runs-on: <label>`; its steps run in that image,
as root in a user namespace of its own. Every flag can also be UZ_<FLAG>
(UZ_MAX=4) or <flag>: under uz: in config.yaml.";

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("Forgejo Actions on your cluster, one throwaway pod per job");
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(cli)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz ci: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    // These two run in the cluster, with no kubeconfig.
    match &cli.command {
        Command::Serve => return ci::serve::run(ci::serve::Config::from_env()?).await,
        Command::CopyRunner { dir } => return copy_runner(dir),
        _ => {}
    }
    let context = match cli.context {
        Some(c) => c,
        None => current_context()?,
    };
    match cli.command {
        Command::Enable { image, vars } => {
            let vars = load_vars(&context, vars)?;
            enable(&context, &vars, image).await
        }
        Command::Up {
            pool,
            scope,
            label,
            max,
            cpu,
            memory,
            timeout,
            cache,
            vars,
        } => {
            let vars = load_vars(&context, vars)?;
            let flags = PoolFlags {
                scope: flag::value(scope, "--scope"),
                labels: labels_flag(label)?,
                max: flag::value(max.map(|m| m.to_string()), "--max")
                    .map(|m| m.parse::<u32>().context("--max: want a number"))
                    .transpose()?,
                cpu: flag::value(cpu, "--cpu"),
                memory: flag::value(memory, "--memory"),
                timeout: flag::value(timeout, "--timeout"),
                cache: flag::value(cache.map(|c| c.to_string()), "--cache")
                    .map(|c| c.parse::<bool>().context("--cache: want true or false"))
                    .transpose()?,
            };
            up(&context, &vars, &pool, flags).await
        }
        Command::Ls => ls(&context).await,
        Command::Logs { job, follow } => logs(&context, &job, follow).await,
        Command::Down { pool, vars } => {
            let vars = load_vars(&context, vars)?;
            down(&context, &vars, &pool).await
        }
        Command::Apply { vars } => {
            let vars = load_vars(&context, vars)?;
            apply(&context, &vars).await
        }
        Command::Save => save(&context).await,
        Command::Check { vars } => {
            let vars = load_vars(&context, vars)?;
            check(&context, &edge_ports(var(&vars, "forgejo_ssh_port")?)).await
        }
        Command::Disable { purge, vars } => {
            let vars = load_vars(&context, vars)?;
            disable(&context, &vars, purge).await
        }
        Command::Serve | Command::CopyRunner { .. } => unreachable!(),
    }
}

/// The user config for `context`, as `uz kube sync` reads it.
fn load_vars(context: &str, args: VarArgs) -> Result<Vars> {
    Vars::load(LoadOptions {
        profile: None,
        extra: args.extra_vars,
        roles_dir: None,
        config_file: args.config,
        overlay: vec!["kube".into(), context.to_string()],
    })
}

/// `registry_host`, the cluster's own registry, when it has one.
fn registry_host(vars: &Vars) -> Result<Option<String>> {
    Ok(var::<String>(vars, "registry_host")?
        .map(|r| r.trim().trim_end_matches('.').to_lowercase())
        .filter(|r| !r.is_empty()))
}

/// Forgejo, as the jobs and this machine reach it.
fn forgejo_url(context: &str, vars: &Vars) -> Result<String> {
    match var::<String>(vars, "forgejo_host")? {
        Some(host) if !host.trim().is_empty() => Ok(format!("https://{}", host.trim())),
        _ => bail!(
            "no forgejo_host for {context}: set it under kube: {context}: in \
             ~/.config/uzcode/kube.yaml, or pass -e forgejo_host=HOST"
        ),
    }
}

fn pools_path(vars: &Vars, context: &str) -> PathBuf {
    ci::pools_path(&vars.home, context)
}

fn home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")
}

async fn nodes(context: &str) -> Result<Vec<Node>> {
    let json = kubectl(context, &["get", "nodes", "-o", "json"]).await?;
    parse_nodes(&json).context("reading the cluster's nodes")
}

async fn exists(context: &str, namespace: &str, what: &str) -> Result<bool> {
    let out = kubectl(
        context,
        &[
            "-n",
            namespace,
            "get",
            what,
            "--ignore-not-found",
            "-o",
            "name",
        ],
    )
    .await?;
    Ok(!out.trim().is_empty())
}

async fn enabled(context: &str) -> Result<bool> {
    exists(
        context,
        SYSTEM_NAMESPACE,
        &format!("configmap/{POOLS_CONFIG}"),
    )
    .await
}

async fn apply_list(context: &str, items: Vec<Value>) -> Result<()> {
    let list = json!({"apiVersion": "v1", "kind": "List", "items": items});
    kubectl_stdin(context, &["apply", "-f", "-"], &list.to_string()).await?;
    Ok(())
}

/// The namespaces, the jobs' policy for the nodes there are now, the
/// controller's policy and what it may do.
async fn base(context: &str, vars: &Vars) -> Result<(bool, ci::Kernel)> {
    let nodes = nodes(context).await?;
    let kernel = ci::kernel(&nodes);
    let mut items = ci::namespaces(&kernel);
    items.extend(ci::default_accounts());
    items.push(ci::job_policy(
        &nodes,
        &edge_ports(var(vars, "forgejo_ssh_port")?),
    ));
    items.push(ci::system_policy());
    items.extend(ci::rbac());
    apply_list(context, items).await?;
    Ok((
        nodes.iter().any(|n| n.label(ZONE_LABEL) == Some(ZONE)),
        kernel,
    ))
}

/// The cluster's RustFS with its root keys, through a port-forward that
/// lasts as long as the first half.
async fn rustfs_root(context: &str) -> Result<(Forward, Store)> {
    let secret = kubectl_json(
        context,
        &[
            "-n",
            rustfs::NAMESPACE,
            "get",
            "secret",
            rustfs::ROOT_SECRET,
        ],
    )
    .await
    .context("reading the RustFS root keys: a compile cache needs `uz kube sync -t rustfs`")?;
    let forward = port_forward(
        context,
        rustfs::NAMESPACE,
        &format!("svc/{}", rustfs::NAME),
        rustfs::PORT,
    )
    .await?;
    let root = Store::new(
        &forward.url,
        &fs::secret_field(&secret, "access-key")?,
        &fs::secret_field(&secret, "secret-key")?,
    );
    Ok((forward, root))
}

/// The compile caches of the pools that have one: the ci-cache bucket on
/// the cluster's RustFS, a user for each pool that may touch only the
/// pool's prefix of it, and the secret in `ci` the pool's jobs take
/// sccache's settings and that user's key from. The key is made once and
/// kept in that secret, the one place it lives.
async fn caches(context: &str, pools: &Pools) -> Result<()> {
    let cached: Vec<&String> = pools
        .iter()
        .filter(|(_, p)| p.cache)
        .map(|(n, _)| n)
        .collect();
    if cached.is_empty() {
        return Ok(());
    }
    let host = fs::public_host(context).await?;
    let (forward, root) = rustfs_root(context).await?;
    if !root.buckets().await?.iter().any(|(b, _)| b == CACHE_BUCKET) {
        root.make_bucket(CACHE_BUCKET).await?;
    }
    // sccache never deletes from S3: without an expiry the bucket grows
    // until RustFS's volume is full (#159).
    if root.expiry(CACHE_BUCKET).await? != Some(CACHE_DAYS) {
        root.expire_after(CACHE_BUCKET, CACHE_DAYS).await?;
        let now = root.expiry(CACHE_BUCKET).await?;
        if now != Some(CACHE_DAYS) {
            bail!("RustFS didn't keep {CACHE_BUCKET}'s expiry: it says {now:?} days");
        }
        println!("{CACHE_BUCKET}'s entries now expire {CACHE_DAYS} days after they're written");
    }
    let users = root.users().await?;
    for name in cached {
        let user = ci::cache_name(name);
        let have = kubectl(
            context,
            &[
                "-n",
                NAMESPACE,
                "get",
                "secret",
                &user,
                "--ignore-not-found",
                "-o",
                "json",
            ],
        )
        .await?;
        let kept = if have.trim().is_empty() {
            None
        } else {
            fs::secret_field(&serde_json::from_str(&have)?, "AWS_SECRET_ACCESS_KEY").ok()
        };
        let key = match kept {
            Some(key) => key,
            None => password::generate(
                40,
                Charset {
                    letters: true,
                    digits: true,
                    symbols: false,
                },
            )?,
        };
        root.add_policy(&user, &ci::cache_policy(name)).await?;
        // The user is right when its key writes the pool's prefix under its
        // policy, and nothing outside it.
        let cache = Store::new(&forward.url, &user, &key);
        let probe = format!("{name}/.uz-ci-check");
        let attached = users[&user]["policyName"].as_str() == Some(user.as_str());
        if !attached
            || cache
                .put(CACHE_BUCKET, &probe, b"ok".to_vec())
                .await
                .is_err()
        {
            root.add_user(&user, &key).await?;
            root.set_user_policy(&user, &user).await?;
            cache
                .put(CACHE_BUCKET, &probe, b"ok".to_vec())
                .await
                .with_context(|| format!("{user} can't write {CACHE_BUCKET}:{name}/"))?;
        }
        if cache
            .put(CACHE_BUCKET, ".uz-ci-check", b"no".to_vec())
            .await
            .is_ok()
        {
            let _ = root.remove(CACHE_BUCKET, ".uz-ci-check").await;
            bail!("{user} may write outside {CACHE_BUCKET}:{name}/; its policy isn't enforced");
        }
        put_secret(
            context,
            NAMESPACE,
            &user,
            &ci::cache_secret(name, &host, &key),
        )
        .await?;
        eprintln!("pool {name} has a compile cache in {CACHE_BUCKET}:{name}/ on {host}");
    }
    Ok(())
}

/// Removes the RustFS users of the pools' caches. Their secrets went with
/// the pools' (clear_pool), and a key nobody holds any more shouldn't work
/// either. What they cached stays, for a pool made again.
async fn drop_caches(context: &str, pools: &Pools) -> Result<()> {
    let cached: Vec<&String> = pools
        .iter()
        .filter(|(_, p)| p.cache)
        .map(|(n, _)| n)
        .collect();
    if cached.is_empty() {
        return Ok(());
    }
    let (_forward, root) = rustfs_root(context).await?;
    for name in cached {
        root.remove_user(&ci::cache_name(name)).await?;
    }
    Ok(())
}

/// Runs `forgejo ARGS` in the Forgejo pod.
async fn forgejo_cli(context: &str, args: &[&str]) -> Result<String> {
    let mut all = vec![
        "-n",
        "forgejo",
        "exec",
        "deploy/forgejo",
        "-c",
        "forgejo",
        "--",
        "forgejo",
    ];
    all.extend(args);
    kubectl(context, &all).await
}

/// Whether Forgejo has an account named `name`, from `admin user list`.
fn has_user(table: &str, name: &str) -> bool {
    table.lines().any(|l| {
        l.split_whitespace()
            .nth(1)
            .is_some_and(|u| u.eq_ignore_ascii_case(name))
    })
}

/// The bot's token in ci-system, made with the bot the first time. It is
/// never printed.
async fn ensure_token(context: &str, host: &str) -> Result<()> {
    if exists(context, SYSTEM_NAMESPACE, &format!("secret/{TOKEN_SECRET}")).await? {
        return Ok(());
    }
    let users = forgejo_cli(context, &["admin", "user", "list"]).await?;
    if !has_user(&users, BOT) {
        let email = format!("{BOT}@{host}");
        forgejo_cli(
            context,
            &[
                "admin",
                "user",
                "create",
                "--username",
                BOT,
                "--email",
                &email,
                "--fullname",
                "uz ci",
                "--random-password",
                "--admin",
                "--must-change-password=false",
            ],
        )
        .await
        .context("making the uz-ci account in Forgejo")?;
        eprintln!("made the Forgejo account {BOT}, a site admin, for the controller");
    }
    let name = format!(
        "{BOT}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs()
    );
    let out = forgejo_cli(
        context,
        &[
            "admin",
            "user",
            "generate-access-token",
            "--username",
            BOT,
            "--token-name",
            &name,
            "--scopes",
            "write:organization,write:repository",
            "--raw",
        ],
    )
    .await
    .context("making the uz-ci account's token")?;
    let token = out
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .context("Forgejo gave no token")?;
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": TOKEN_SECRET, "namespace": SYSTEM_NAMESPACE},
        "stringData": {"token": token},
    });
    put_secret(context, SYSTEM_NAMESPACE, TOKEN_SECRET, &secret).await
}

/// The bot's token, from the cluster.
async fn token(context: &str) -> Result<Option<String>> {
    use base64::Engine;
    let out = kubectl(
        context,
        &[
            "-n",
            SYSTEM_NAMESPACE,
            "get",
            "secret",
            TOKEN_SECRET,
            "--ignore-not-found",
            "-o",
            "jsonpath={.data.token}",
        ],
    )
    .await?;
    if out.trim().is_empty() {
        return Ok(None);
    }
    let token = base64::engine::general_purpose::STANDARD
        .decode(out.trim())
        .context("reading the uz-ci token")?;
    Ok(Some(String::from_utf8_lossy(&token).trim().to_string()))
}

async fn enable(context: &str, vars: &Vars, image: Option<String>) -> Result<()> {
    let url = forgejo_url(context, vars)?;
    let host = url.trim_start_matches("https://").to_string();
    let registry = registry_host(vars)?;
    let image = flag::value(image, "--image")
        .or(var(vars, "ci_image")?)
        .or_else(|| {
            registry
                .as_ref()
                .map(|r| format!("{r}/{IMAGE_NAME}:latest"))
        })
        .with_context(|| {
            format!(
                "no image for the controller: set registry_host (or ci_image) under kube: \
                 {context}:, push it with `make -C lib/uz ci-push`, or pass --image"
            )
        })?;
    let pull_from = registry.filter(|r| image.starts_with(&format!("{r}/")));

    let (zoned, kernel) = base(context, vars).await?;
    if let Some(registry) = &pull_from {
        pull_secret(context, SYSTEM_NAMESPACE, PULL_SECRET, registry).await?;
        pull_secret(context, NAMESPACE, PULL_SECRET, registry).await?;
    }
    ensure_token(context, &host).await?;
    let pools = ci::read_pools(&pools_path(vars, context))?;
    caches(context, &pools).await?;
    let setup = Setup {
        image: image.clone(),
        forgejo_url: url.clone(),
        pull_secret: pull_from.is_some(),
        zoned,
        kernel: kernel.clone(),
    };
    apply_list(
        context,
        vec![ci::pools_config(&pools), ci::controller(&setup)],
    )
    .await?;
    // The image is a moving tag: pull it again.
    let deploy = format!("deployment/{CONTROLLER}");
    kubectl(
        context,
        &["-n", SYSTEM_NAMESPACE, "rollout", "restart", &deploy],
    )
    .await?;
    eprintln!("waiting for the controller ({image})...");
    kubectl(
        context,
        &[
            "-n",
            SYSTEM_NAMESPACE,
            "rollout",
            "status",
            &deploy,
            "--timeout=3m",
        ],
    )
    .await
    .with_context(|| {
        format!(
            "the controller did not come up; `kubectl -n {SYSTEM_NAMESPACE} describe pod -l \
             app.kubernetes.io/name={CONTROLLER}` says why"
        )
    })?;
    println!(
        "uz ci runs Forgejo Actions from {url} on {context}, in {NAMESPACE}{}",
        if zoned {
            ", on the ci zone's nodes"
        } else {
            " (no ci zone: on any worker; `uz kube enable HOST --zone ci` makes one)"
        }
    );
    println!("the jobs run {}", kernel.describe());
    if pools.is_empty() {
        println!("no pools yet: `uz ci up ORG` adds one");
    } else {
        print_pools(&pools, &[]);
    }
    Ok(())
}

/// What `uz ci up` was given.
struct PoolFlags {
    scope: Option<String>,
    labels: Vec<(String, String)>,
    max: Option<u32>,
    cpu: Option<String>,
    memory: Option<String>,
    timeout: Option<String>,
    cache: Option<bool>,
}

/// The `--label`s, else `UZ_LABEL` or `label:` in the config, separated
/// by commas.
fn labels_flag(given: Vec<String>) -> Result<Vec<(String, String)>> {
    let given = if given.is_empty() {
        flag::value(None, "--label")
            .map(|l| l.split(',').map(str::to_string).collect())
            .unwrap_or_default()
    } else {
        given
    };
    given.iter().map(|l| ci::parse_label(l)).collect()
}

/// `name` as it is with `flags` laid over it, or new.
fn pool_from(
    name: &str,
    old: Option<&Pool>,
    flags: PoolFlags,
    registry: Option<&str>,
) -> Result<Pool> {
    let labels = if flags.labels.is_empty() {
        match old {
            Some(old) => old.labels.clone(),
            None => {
                let registry = registry
                    .context("no registry_host for the default image: pass --label debian=IMAGE")?;
                [(
                    "debian".to_string(),
                    format!("{registry}/uzcode-base:latest"),
                )]
                .into()
            }
        }
    } else {
        flags.labels.into_iter().collect()
    };
    let pool = Pool {
        scope: flags
            .scope
            .or_else(|| old.map(|o| o.scope.clone()))
            .unwrap_or_else(|| name.to_string()),
        labels,
        max: flags.max.or(old.map(|o| o.max)).unwrap_or(2),
        cpu: flags.cpu.or_else(|| old.and_then(|o| o.cpu.clone())),
        memory: flags.memory.or_else(|| old.and_then(|o| o.memory.clone())),
        timeout: flags
            .timeout
            .or_else(|| old.map(|o| o.timeout.clone()))
            .unwrap_or_else(|| ci::DEFAULT_TIMEOUT.into()),
        cache: flags.cache.or(old.map(|o| o.cache)).unwrap_or(false),
    };
    ci::check_pool(name, &pool)?;
    Ok(pool)
}

async fn up(context: &str, vars: &Vars, name: &str, flags: PoolFlags) -> Result<()> {
    ci::check_pool_name(name)?;
    let path = pools_path(vars, context);
    let mut pools = ci::read_pools(&path)?;
    let registry = registry_host(vars)?;
    let pool = pool_from(name, pools.get(name), flags, registry.as_deref())?;
    pools.insert(name.to_string(), pool.clone());
    ci::write_pools(&path, &pools)?;
    if enabled(context).await? {
        caches(context, &Pools::from([(name.to_string(), pool.clone())])).await?;
        apply_list(context, vec![ci::pools_config(&pools)]).await?;
        println!(
            "pool {name} runs the jobs of {} on {context}: runs-on {}",
            pool.scope,
            pool.labels.keys().cloned().collect::<Vec<_>>().join(", ")
        );
    } else {
        println!(
            "pool {name} is in {}; `uz ci enable` delivers it to {context}",
            path.display()
        );
    }
    Ok(())
}

async fn cluster_pools(context: &str) -> Result<Pools> {
    let out = kubectl(
        context,
        &[
            "-n",
            SYSTEM_NAMESPACE,
            "get",
            "configmap",
            POOLS_CONFIG,
            "--ignore-not-found",
            "-o",
            "json",
        ],
    )
    .await?;
    if out.trim().is_empty() {
        return Ok(Pools::new());
    }
    ci::pools_from_config(&serde_json::from_str(&out)?)
}

fn print_pools(pools: &Pools, jobs: &[ci::JobRow]) {
    let width = pools.keys().map(|n| n.len()).max().unwrap_or(4).max(4);
    println!(
        "{:width$}  {:5}  {:7}  SCOPE / LABELS",
        "POOL", "MAX", "RUNNING"
    );
    for (name, p) in pools {
        let running = jobs.iter().filter(|j| &j.pool == name).count();
        let labels: Vec<String> = p.labels.iter().map(|(l, i)| format!("{l}={i}")).collect();
        println!(
            "{name:width$}  {:5}  {running:7}  {} / {}{}",
            p.max,
            p.scope,
            labels.join(", "),
            if p.cache { " (compile cache)" } else { "" }
        );
    }
}

async fn ls(context: &str) -> Result<()> {
    if !enabled(context).await? {
        println!("uz ci is not enabled on {context}; `uz ci enable` sets it up");
        return Ok(());
    }
    let pools = cluster_pools(context).await?;
    let pods = kubectl_json(
        context,
        &[
            "-n",
            NAMESPACE,
            "get",
            "pods",
            "-l",
            &format!("{MANAGED_BY}={CONTROLLER}"),
        ],
    )
    .await?;
    let jobs = ci::job_rows(&pods);
    if pools.is_empty() {
        println!("no pools on {context}; `uz ci up ORG` adds one");
    } else {
        print_pools(&pools, &jobs);
    }
    let home = home()?;
    if let Ok(local) = ci::read_pools(&ci::pools_path(&home, context))
        && local != pools
    {
        println!(
            "(the user config's pools differ: `uz ci apply` delivers them, `uz ci save` takes these in)"
        );
    }
    if !jobs.is_empty() {
        println!();
        let width = jobs.iter().map(|j| j.pool.len()).max().unwrap_or(4).max(4);
        println!(
            "{:8}  {:width$}  {:10}  {:12}  NAME",
            "JOB", "POOL", "STATE", "NODE"
        );
        for j in &jobs {
            println!(
                "{:8}  {:width$}  {:10}  {:12}  {}",
                j.job, j.pool, j.phase, j.node, j.name
            );
        }
    }
    Ok(())
}

/// Replaces this process with `kubectl logs` of the job's pod.
async fn logs(context: &str, job: &str, follow: bool) -> Result<()> {
    let pods = kubectl_json(
        context,
        &[
            "-n",
            NAMESPACE,
            "get",
            "pods",
            "-l",
            &format!("{MANAGED_BY}={CONTROLLER}"),
        ],
    )
    .await?;
    let rows = ci::job_rows(&pods);
    let Some(row) = rows.iter().rev().find(|r| r.pod == job || r.job == job) else {
        bail!(
            "no pod runs job {job} on {context}: it is done, or not started; \
             Forgejo keeps the log of every job"
        );
    };
    let mut cmd = std::process::Command::new("kubectl");
    cmd.args([
        "--context",
        context,
        "-n",
        NAMESPACE,
        "logs",
        &row.pod,
        "-c",
        "job",
    ]);
    if follow {
        cmd.arg("-f");
    }
    let err = cmd.exec();
    bail!("running kubectl: {err}")
}

/// Removes `pool`'s pods and tokens, and its runners from Forgejo.
async fn clear_pool(context: &str, url: &str, name: &str, pool: &Pool) -> Result<()> {
    kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
            "delete",
            "pods,secrets",
            "-l",
            &format!("{POOL_LABEL}={name}"),
            "--ignore-not-found",
            "--wait=false",
        ],
    )
    .await?;
    let Some(token) = token(context).await? else {
        return Ok(());
    };
    let forgejo = Forgejo::new(url, &token)?;
    let scope = ci::scope_path(&pool.scope)?;
    let mut removed = 0;
    for r in forgejo.runners(&scope).await? {
        if ci::is_pools_runner(name, &r.name) {
            forgejo.unregister(&scope, r.id).await?;
            removed += 1;
        }
    }
    if removed > 0 {
        eprintln!(
            "removed {removed} runner registration(s) of {name} from {}",
            pool.scope
        );
    }
    Ok(())
}

async fn down(context: &str, vars: &Vars, name: &str) -> Result<()> {
    ci::check_pool_name(name)?;
    let path = pools_path(vars, context);
    let mut local = ci::read_pools(&path)?;
    let mut remote = cluster_pools(context).await?;
    let Some(pool) = local.remove(name).or_else(|| remote.get(name).cloned()) else {
        bail!("no pool {name} on {context}; `uz ci ls` lists them");
    };
    remote.remove(name);
    ci::write_pools(&path, &local)?;
    if enabled(context).await? {
        apply_list(context, vec![ci::pools_config(&local)]).await?;
        // A round of the controller, so it starts nothing more for it.
        tokio::time::sleep(Duration::from_secs(6)).await;
    }
    clear_pool(context, &forgejo_url(context, vars)?, name, &pool).await?;
    drop_caches(context, &Pools::from([(name.to_string(), pool)])).await?;
    println!("pool {name} is gone from {context}");
    Ok(())
}

async fn apply(context: &str, vars: &Vars) -> Result<()> {
    if !enabled(context).await? {
        bail!("uz ci is not enabled on {context}; `uz ci enable` sets it up with the pools");
    }
    let pools = ci::read_pools(&pools_path(vars, context))?;
    base(context, vars).await?;
    caches(context, &pools).await?;
    apply_list(context, vec![ci::pools_config(&pools)]).await?;
    println!("delivered {} pool(s) to {context}", pools.len());
    print_pools(&pools, &[]);
    Ok(())
}

/// `uz ci check`: the audit of the job pods, then the probe from each ci
/// node.
async fn check(context: &str, edge_ports: &[u16]) -> Result<()> {
    let Some((image, pulls)) = ci::probe_image(context).await? else {
        bail!("no pools on {context} to check with; `uz ci up ORG` adds one");
    };
    let (pods, mut problems) = probe::audit(context, &[NAMESPACE]).await?;
    println!("{pods} job pod(s) checked for a token, host access and the NetworkPolicy");
    let nodes = nodes(context).await?;
    let services = kubectl_json(context, &["get", "services", "-A"]).await?;
    eprintln!(
        "probing every node, the metadata address and the Services from the ci zone ({image})..."
    );
    let reports = probe::probe_zone(
        context, NAMESPACE, ZONE, &nodes, &services, edge_ports, &image, &pulls,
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
            "the CI jobs aren't kept away from the nodes:\n- {}",
            problems.join("\n- ")
        );
    }
    println!(
        "the CI jobs reach the internet and the edge, and no node, Service or metadata address"
    );
    Ok(())
}

async fn save(context: &str) -> Result<()> {
    if !enabled(context).await? {
        bail!("uz ci is not enabled on {context}: nothing to save");
    }
    let pools = cluster_pools(context).await?;
    let path = ci::pools_path(&home()?, context);
    ci::write_pools(&path, &pools)?;
    println!("{} pool(s) of {context} in {}", pools.len(), path.display());
    Ok(())
}

async fn disable(context: &str, vars: &Vars, purge: bool) -> Result<()> {
    let url = forgejo_url(context, vars)?;
    let pools = cluster_pools(context).await?;
    // The controller first, so it starts nothing more.
    kubectl(
        context,
        &[
            "-n",
            SYSTEM_NAMESPACE,
            "delete",
            "deployment",
            CONTROLLER,
            "--ignore-not-found",
            "--wait",
        ],
    )
    .await?;
    for (name, pool) in &pools {
        clear_pool(context, &url, name, pool).await?;
    }
    drop_caches(context, &pools).await?;
    kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
            "delete",
            "pods,secrets",
            "-l",
            &format!("{MANAGED_BY}={CONTROLLER}"),
            "--ignore-not-found",
        ],
    )
    .await?;
    for ns in [NAMESPACE, SYSTEM_NAMESPACE] {
        kubectl(
            context,
            &[
                "-n",
                ns,
                "delete",
                "rolebinding,role",
                CONTROLLER,
                "--ignore-not-found",
            ],
        )
        .await?;
    }
    kubectl(
        context,
        &[
            "-n",
            SYSTEM_NAMESPACE,
            "delete",
            &format!("configmap/{POOLS_CONFIG}"),
            &format!("serviceaccount/{CONTROLLER}"),
            "--ignore-not-found",
        ],
    )
    .await?;
    if !purge {
        println!(
            "uz ci is off on {context}; the token stays in {SYSTEM_NAMESPACE} for the next \
             `uz ci enable` (--purge removes it, and the uz-ci account)"
        );
        return Ok(());
    }
    kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
            "delete",
            &format!("networkpolicy/{POLICY}"),
            &format!("secret/{PULL_SECRET}"),
            "--ignore-not-found",
        ],
    )
    .await?;
    kubectl(
        context,
        &[
            "delete",
            "namespace",
            SYSTEM_NAMESPACE,
            "--ignore-not-found",
        ],
    )
    .await?;
    let users = forgejo_cli(context, &["admin", "user", "list"]).await?;
    if has_user(&users, BOT) {
        forgejo_cli(
            context,
            &["admin", "user", "delete", "--username", BOT, "--purge"],
        )
        .await
        .context("removing the uz-ci account from Forgejo")?;
    }
    println!("uz ci is gone from {context}, with its token and the uz-ci account");
    Ok(())
}

/// Copies the runner and the CA bundle out of this image into `dir`, for
/// a job pod's container.
fn copy_runner(dir: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for (from, name, mode) in [
        (ci::RUNNER_BINARY, "forgejo-runner", 0o755),
        (ci::CA_BUNDLE, "ca-certificates.crt", 0o644),
    ] {
        let to = dir.join(name);
        std::fs::copy(from, &to).with_context(|| format!("copying {from} to {}", to.display()))?;
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags() -> PoolFlags {
        PoolFlags {
            scope: None,
            labels: vec![],
            max: None,
            cpu: None,
            memory: None,
            timeout: None,
            cache: None,
        }
    }

    #[test]
    fn a_new_pool_has_defaults_and_an_old_one_keeps_what_it_had() {
        let p = pool_from("uzcode", None, flags(), Some("registry.example.com")).unwrap();
        assert_eq!(p.scope, "uzcode");
        assert_eq!(p.max, 2);
        assert_eq!(
            p.labels["debian"],
            "registry.example.com/uzcode-base:latest"
        );
        assert!(pool_from("uzcode", None, flags(), None).is_err());
        let changed = pool_from(
            "uzcode",
            Some(&p),
            PoolFlags {
                max: Some(4),
                ..flags()
            },
            None,
        )
        .unwrap();
        assert_eq!(changed.max, 4);
        assert_eq!(changed.labels, p.labels);
        assert!(
            pool_from(
                "x",
                None,
                PoolFlags {
                    scope: Some("a/b/c".into()),
                    ..flags()
                },
                Some("r")
            )
            .is_err()
        );
        assert!(has_user(
            "ID   Username  Email\n3    uz-ci     uz-ci@x\n",
            "uz-ci"
        ));
        assert!(!has_user(
            "ID   Username  Email\n3    evgnomon  e@x\n",
            "uz-ci"
        ));
    }
}
