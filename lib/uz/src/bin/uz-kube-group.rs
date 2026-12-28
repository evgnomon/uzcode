// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-kube-group`: `uz kube group`, see [`uz::kube::groups`].

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use uz::kube::cluster::current_context;
use uz::kube::groups::{
    self, CONFIG, Groups, NAMESPACE, check_groups, groups_from_config, groups_path,
    parse_group_nodes, providers_used, read_groups, write_groups,
};
use uz::kube::join::{self, JOIN_ADDRESS_ANNOTATION, Release, Token};
use uz::kube::remote::{kubectl, kubectl_stdin};

/// Node groups: every node of the cluster in a group that keeps itself at
/// its size (ADR-0002).
///
/// The groups live in ~/.config/uzcode/kube/<context>/groups.yaml. Each
/// says what its nodes are (controller, worker, ingress or bastion, and
/// their zone), which providers, server types and locations they come
/// from, how many there are, and the Floating IPs they hold. The
/// autoscaler reads them from the cluster.
#[derive(Parser)]
#[command(name = "uz kube group", bin_name = "uz kube group", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT", global = true)]
    context: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Each group with its nodes: state, provider, location, age, and
    /// whether each is up to date; its places, with the volumes bound to
    /// each and a place holding volumes with no node of the group; why a
    /// node can't be placed; then the nodes in no group.
    Ls,
    /// Check the groups in the user config and deliver them to the
    /// cluster, with the providers' credentials (from HCLOUD_TOKEN,
    /// UPCLOUD_TOKEN or the vault, as `uz vm` finds them; never printed).
    /// A Floating IP listed without its address is made at its provider
    /// first and written back into groups.yaml. With a bastion group, the
    /// bastion's keys and settings go too (`uz bastion apply`), so the
    /// autoscaler can bring up a new one your machines know.
    Apply {
        /// Deliver the groups only, keeping the credentials the cluster has.
        #[arg(long)]
        no_tokens: bool,
    },
    /// Write the groups the cluster has into the user config, and the
    /// bastion's keys into the vault (`uz bastion save`).
    Save,
    /// Check the groups in the user config, touching nothing.
    Check,
    /// The admins' passkeys (#152): the ones each admin of the controllers
    /// group's `oidc` made on uzcode.ai (Account, Admin passkeys), and
    /// whether the user config has them. The controllers' signer gives an
    /// admin's kubectl a token only after a touch of one the config has
    /// and `apply` delivered. `pull` takes the new ones into groups.yaml.
    Passkeys {
        /// `pull`: take the new ones into groups.yaml.
        #[arg(value_parser = ["pull"])]
        action: Option<String>,
        /// Where uzcode's API is [default: uzcode_api, see `uz help`].
        #[arg(long, env = "UZ_API_URL")]
        api: Option<String>,
    },
    /// Make a new node of GROUP: a server that joins the cluster by itself
    /// on first boot. Its user-data installs uzcoded and hands it a join
    /// bundle (a one-hour, single-use token, a controller, its zone, group
    /// and location labels, and the group's Floating IPs); the
    /// controllers let the server in by its address until its node is
    /// there, then put it in its zone and delete the token. Workers and
    /// ingress only; the autoscaler does the same on its own (#93).
    Add {
        /// The group, as in groups.yaml.
        group: String,
        /// One of the group's providers [default: its first].
        #[arg(long)]
        provider: Option<String>,
        /// One of the provider's locations in the group [default: the one
        /// with the fewest of the group's nodes].
        #[arg(long)]
        location: Option<String>,
        /// The server's and node's name [default: GROUP-xxxxxx].
        #[arg(long)]
        name: Option<String>,
        /// The uzcoded release the server installs, e.g. v0.4.5 [default:
        /// the cluster's own build if `uz daemon publish` gave it one, else
        /// this uz's release, else the latest].
        #[arg(long, value_name = "TAG")]
        release: Option<String>,
        /// Return once the server is made, without waiting for its node.
        #[arg(long)]
        no_wait: bool,
    },
    /// Put nodes made by hand into their groups, so the autoscaler counts
    /// them and replaces them when they die: a controller goes in the
    /// controllers' group, any other node in the group of its zone that
    /// has its provider and location. Nodes in a group already are left
    /// as they are.
    Adopt {
        /// The nodes [default: every node in no group].
        nodes: Vec<String>,
        /// The group to put them in, rather than the one that fits.
        #[arg(long)]
        group: Option<String>,
        /// Say what would be labelled, touching nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Take a node of a group away for good: drain it (PDBs respected),
    /// delete its Node, and delete its server at its provider. The group
    /// isn't told to be smaller, so the autoscaler makes another. A
    /// controller is marked for replacement instead: the autoscaler
    /// brings a new one into etcd first, then removes this one.
    Remove {
        /// The node, as `kubectl get nodes` names it.
        node: String,
        /// Delete it without draining it first.
        #[arg(long)]
        no_drain: bool,
    },
    /// Mark nodes of GROUP out of date, so they're rotated: the
    /// autoscaler replaces them one at a time, the new node Ready (where
    /// the old one's volumes are) before the old one is drained, PDBs
    /// respected, and deleted; a controller joins etcd first. It does the
    /// same by itself when the group's template changes (image, server
    /// types, providers, locations) or a node is older than max_age. A
    /// node with a local volume isn't rotated until its data moves.
    Rotate {
        /// The group, as in groups.yaml.
        group: String,
        /// Only this node [default: every node of the group].
        node: Option<String>,
    },
    /// The end-to-end heal test (#98): kill nodes the ways they die and
    /// check the groups bring everything back by themselves. The worker
    /// running single-pod services (Forgejo, Stalwart, RustFS) rotated,
    /// each down less than 2 min (#108), a worker's server deleted (each
    /// back within 5 min) and its Node deleted, an ingress node (the edge
    /// answering on the other), the bastion, the controller holding the
    /// API's Floating IP (kubectl back within 30 s, the kubeconfig
    /// unchanged), a controller (the API up throughout), two controllers
    /// (quorum lost and recovered), and every node in one location powered
    /// off (what's already spread across locations staying served; app
    /// pods with both copies in one place are listed, not checked, #114).
    /// And what changes nodes on purpose or by load (#125): the workers'
    /// image changed (every worker rotated, then back), the ci group moved
    /// to the other provider (and back), each without an outage of a
    /// workload of two copies and with single-pod services down under
    /// 2 min; 20 CI jobs queued (new ci nodes Ready within 5 min) and a
    /// workspace needing a node of its own (running within 3 min), both
    /// groups back to min within 45 min of idle. A change goes on the
    /// groups' ConfigMap only, and is taken back.
    /// Each check first looks, touching nothing: one whose
    /// preconditions don't hold (a hand-made node nothing replaces, a
    /// Floating IP not there yet, a role with one copy) is blocked, says
    /// which issue it waits on, and never runs. Exits non-zero unless
    /// every check passed.
    Verify {
        /// Only say what each check would kill, or why it's blocked.
        #[arg(long)]
        dry_run: bool,
        /// Only these checks, comma-separated: worker-rotate, image,
        /// provider, scale, worker-forced, worker-graceful, ingress, bastion, api-holder, controller,
        /// two-controllers, location.
        #[arg(long, value_delimiter = ',', value_name = "CHECK")]
        only: Vec<String>,
        /// The location to lose [default: the one with the most nodes that
        /// holds a controller not holding the API's IP].
        #[arg(long)]
        location: Option<String>,
    },
}

const EXAMPLES: &str = "\
Examples:
  uz kube group                 the groups and their nodes
  uz kube group check           is groups.yaml right?
  uz kube group apply           deliver it to the cluster
  uz kube group save            take back what the cluster has
  uz kube group passkeys pull   take the admins' new passkeys from uzcode.ai
  uz kube group add ci          one more node of ci, joining on first boot
  uz kube group add workers --provider upcloud --location de-fra1
  uz kube group remove ci-3f9a1c   drain it, delete its node and server
  uz kube group remove cp-2     replace a controller: a new one joins etcd first
  uz kube group rotate workers  replace every worker, one at a time, new first
  uz kube group rotate ci ci-3f9a1c   just that one
  uz kube group adopt           put the nodes made by hand into their groups
  uz kube group verify --dry-run   what the heal test would kill, or why not yet
  uz kube group verify          kill nodes and check everything comes back
  uz kube group verify --only image,provider,scale   rotate and scale (#125)

A group in groups.yaml:

  groups:
    workers:
      role: worker              # controller, worker, ingress or bastion
      zone: worker              # ADR-0001's zone, for workers and ingress
      providers:                # in order of preference
        - name: hetzner
          server_type: cx23
          locations: [nbg1, fsn1]
        - name: upcloud
          server_type: 2xCPU-4GB
          locations: [de-fra1]
      image: debian-13          # the default
      size: 2                   # or min: and max: for workers that scale
      dead_after: 5m            # NotReady this long is dead (10m for controllers)
      max_age: 30d              # older nodes are rotated
      rotate_window: 02:00-05:00   # when nodes running pods on volumes rotate (UTC)
      floating_ips:             # every address advertised outside
        - {ip: 203.0.113.7, for: egress, provider: hetzner, location: fsn1}
        - {for: egress}         # apply makes it, and writes its ip, provider and location

Controllers go one per location (3 locations or more), ingress and the
bastion are groups of one, each with its Floating IP (a warning until it
has one), and a group of 2 or more spans at least 2 locations. A Floating IP only reaches its own
provider's servers in its network zone (Hetzner) or zone (UpCloud), so
every location of its group has to be there. A node takes a free one of
its group's IPs once it's Ready; the IP is freed, never deleted, when the
node goes, and a node going on purpose keeps it until its replacement is
Ready and holds it.";

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("Node groups that keep themselves at their size");
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(cli)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz kube group: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    // The providers' and the releases' APIs go over rustls.
    let _ = rustls_graviola::default_provider().install_default();
    let context = cli.context.map_or_else(current_context, Ok)?;
    match cli.command.unwrap_or(Command::Ls) {
        Command::Ls => ls(&context).await,
        Command::Apply { no_tokens } => apply(&context, no_tokens).await,
        Command::Save => save(&context).await,
        Command::Check => check(&context),
        Command::Passkeys { action, api } => {
            let api = match api {
                Some(api) => api,
                None => uz::endpoints::get()?.api,
            };
            passkeys(&context, &api, action.is_some()).await
        }
        Command::Add {
            group,
            provider,
            location,
            name,
            release,
            no_wait,
        } => {
            let at = Place {
                provider: provider.as_deref(),
                location: location.as_deref(),
                name,
            };
            add(&context, &group, at, release.as_deref(), !no_wait).await
        }
        Command::Remove { node, no_drain } => remove(&context, &node, !no_drain).await,
        Command::Rotate { group, node } => rotate(&context, &group, node.as_deref()).await,
        Command::Adopt {
            nodes,
            group,
            dry_run,
        } => adopt(&context, &nodes, group.as_deref(), dry_run).await,
        Command::Verify {
            dry_run,
            only,
            location,
        } => verify(&context, dry_run, &only, location.as_deref()).await,
    }
}

async fn verify(context: &str, dry_run: bool, only: &[String], place: Option<&str>) -> Result<()> {
    use uz::kube::heal::{self, Drill};
    let drills: Vec<Drill> = if only.is_empty() {
        Drill::ALL.to_vec()
    } else {
        let mut d = only
            .iter()
            .map(|o| Drill::parse(o.trim()))
            .collect::<Result<Vec<_>>>()?;
        d.sort();
        d.dedup();
        d
    };
    let target = heal::Target::new(context).await?;
    println!(
        "uz kube group verify on {context}: {} check(s){}",
        drills.len(),
        if dry_run { ", looking only" } else { "" }
    );
    let (mut passed, mut failed, mut blocked) = (Vec::new(), Vec::new(), Vec::new());
    for drill in drills {
        // Each plans on the cluster as the one before left it.
        let snap = target.snapshot().await?;
        let plan = match heal::plan(&snap, drill, place) {
            Ok(plan) => plan,
            Err(why) => {
                println!("blocked  {:16} {}", drill.name(), drill.title());
                for w in &why {
                    println!("         - {w}");
                }
                blocked.push(drill.name());
                continue;
            }
        };
        if dry_run {
            println!(
                "ready    {:16} {}: {}",
                drill.name(),
                drill.title(),
                plan.describe()
            );
            passed.push(drill.name());
            continue;
        }
        println!(
            "running  {:16} {}: {}",
            drill.name(),
            drill.title(),
            plan.describe()
        );
        let started = std::time::Instant::now();
        match heal::run(&target, &plan, &mut |line| println!("{line}")).await {
            Ok(seen) => {
                println!(
                    "passed   {:16} in {}s",
                    drill.name(),
                    started.elapsed().as_secs()
                );
                for s in seen {
                    println!("         - {s}");
                }
                passed.push(drill.name());
            }
            Err(e) => {
                println!("FAILED   {:16} {e:#}", drill.name());
                failed.push(drill.name());
            }
        }
    }
    println!(
        "{} {}, {} failed, {} blocked",
        passed.len(),
        if dry_run { "ready" } else { "passed" },
        failed.len(),
        blocked.len()
    );
    if failed.is_empty() && blocked.is_empty() {
        Ok(())
    } else {
        bail!(
            "not every check {}: {}",
            if dry_run { "can run" } else { "passed" },
            failed
                .iter()
                .chain(&blocked)
                .copied()
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// The admins' passkeys on uzcode.ai, and with `pull`, the new ones taken
/// into groups.yaml.
async fn passkeys(context: &str, api: &str, pull: bool) -> Result<()> {
    let path = path(context)?;
    let mut groups = read_groups(&path)?;
    let Some(oidc) = groups
        .values_mut()
        .find(|g| g.role == groups::Role::Controller)
        .and_then(|g| g.oidc.as_mut())
    else {
        bail!(
            "the controllers group in {} has no oidc: no admins, so no passkeys",
            path.display()
        );
    };
    let api = api.trim_end_matches('/');
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()?;
    let mut new = Vec::new();
    for admin in oidc.admins.clone() {
        let url = format!("{api}/admin-passkeys");
        let listed: Value = client
            .get(&url)
            .query(&[("admin", admin.as_str())])
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .with_context(|| format!("asking {url} for {admin}'s passkeys"))?
            .json()
            .await?;
        let site = listed["rp_id"].as_str().unwrap_or_default();
        if site != oidc.site() {
            eprintln!(
                "warning: {api} makes passkeys for {site}, not {}; leaving them",
                oidc.site()
            );
            continue;
        }
        for p in listed["passkeys"].as_array().into_iter().flatten() {
            let field = |k: &str| p[k].as_str().unwrap_or_default().to_string();
            let made = chrono::DateTime::from_timestamp(p["created_at"].as_i64().unwrap_or(0), 0)
                .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
                .unwrap_or_default();
            let id = field("id");
            let kept = oidc.passkeys.iter().any(|k| k.id == id);
            println!(
                "{}  {admin}  {:20} made {made}  {id}",
                if kept {
                    "in the config"
                } else {
                    "new          "
                },
                field("name"),
            );
            if !kept {
                new.push(groups::Passkey {
                    id,
                    public_key: field("public_key"),
                    admin: admin.clone(),
                    name: field("name"),
                });
            }
        }
    }
    if new.is_empty() {
        println!("nothing new on {api}");
        return Ok(());
    }
    if !pull {
        println!(
            "{} new: `uz kube group passkeys pull` takes them into {}",
            new.len(),
            path.display()
        );
        return Ok(());
    }
    let count = new.len();
    oidc.passkeys.extend(new);
    check_groups(&groups)?;
    write_groups(&path, &groups)?;
    println!(
        "took {count} passkey(s) into {}; `uz kube group apply` delivers them",
        path.display()
    );
    Ok(())
}

/// The SSH public key new servers take: yours.
fn ssh_public_key() -> Option<String> {
    home()
        .ok()
        .and_then(|h| std::fs::read_to_string(h.join(".ssh/id_ed25519.pub")).ok())
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
}

fn home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")
}

fn path(context: &str) -> Result<PathBuf> {
    Ok(groups_path(&home()?, context))
}

fn check(context: &str) -> Result<()> {
    let path = path(context)?;
    let groups = read_groups(&path)?;
    println!("{} group(s) in {} make sense", groups.len(), path.display());
    for warning in groups::warnings(&groups) {
        eprintln!("warning: {warning}");
    }
    Ok(())
}

async fn cluster_groups(context: &str) -> Result<Option<Groups>> {
    let out = kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
            "get",
            "configmap",
            CONFIG,
            "--ignore-not-found",
            "-o",
            "json",
        ],
    )
    .await?;
    if out.trim().is_empty() {
        return Ok(None);
    }
    groups_from_config(&serde_json::from_str(&out)?).map(Some)
}

/// The uzcoded build `uz daemon publish` gave `context`'s new nodes, if
/// it gave them one (#132).
/// What the controllers that call home keep in [`groups::CALLHOME`], to
/// enroll a new node with; none when it can't be read.
async fn enrollers(context: &str) -> std::collections::BTreeMap<String, join::Enroller> {
    use base64::Engine as _;
    let secret = kubectl(
        context,
        &[
            "-n",
            groups::NAMESPACE,
            "get",
            "secret",
            groups::CALLHOME,
            "--ignore-not-found",
            "-o",
            "json",
        ],
    )
    .await
    .ok()
    .and_then(|out| serde_json::from_str::<Value>(&out).ok())
    .unwrap_or_default();
    let data = secret["data"].as_object().into_iter().flatten();
    join::enrollers(data.filter_map(|(name, value)| {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(value.as_str()?)
            .ok()?;
        Some((name.clone(), bytes))
    }))
}

async fn published(context: &str) -> Result<Option<Release>> {
    let out = kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
            "get",
            "configmap",
            join::PUBLISHED,
            "--ignore-not-found",
            "-o",
            "json",
        ],
    )
    .await?;
    if out.trim().is_empty() {
        return Ok(None);
    }
    Release::published(&serde_json::from_str(&out)?)
}

async fn ls(context: &str) -> Result<()> {
    let groups = match cluster_groups(context).await? {
        Some(groups) => groups,
        None => {
            let path = path(context)?;
            let groups = read_groups(&path)?;
            if groups.is_empty() {
                println!(
                    "{context} has no node groups yet; write them in {} and \
                     `uz kube group apply` (see `uz kube group -h`)",
                    path.display()
                );
            } else {
                println!(
                    "{} group(s) in {}, not delivered yet: `uz kube group apply`",
                    groups.len(),
                    path.display()
                );
            }
            groups
        }
    };
    let nodes: Value =
        serde_json::from_str(&kubectl(context, &["get", "nodes", "-o", "json"]).await?)
            .context("reading the cluster's nodes")?;
    match published(context).await {
        Ok(Some(build)) => println!(
            "new nodes get uzcoded {} (`uz daemon publish`; `uz daemon publish release` goes \
             back to releases)",
            build.tag
        ),
        Ok(None) => println!("new nodes get the latest uzcoded release"),
        Err(e) => println!("new nodes get the latest uzcoded release: {e:#}"),
    }
    let now = chrono::Utc::now().timestamp();
    let bastions = bastion_servers(context, &groups, now).await;
    let placements = placements(context).await;
    for line in groups::report_with(
        &groups,
        &parse_group_nodes(&nodes, now),
        &bastions,
        &placements,
    ) {
        println!("{line}");
    }
    Ok(())
}

/// Where each group is and what's bound there, as the autoscaler last
/// said in its status ConfigMap (#105); none before it ran.
async fn placements(context: &str) -> BTreeMap<String, groups::Placement> {
    let out = kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
            "get",
            "configmap",
            groups::STATUS,
            "--ignore-not-found",
            "-o",
            "json",
        ],
    )
    .await
    .unwrap_or_default();
    serde_json::from_str::<Value>(&out)
        .ok()
        .and_then(|c| serde_json::from_str::<Value>(c["data"][groups::STATUS_KEY].as_str()?).ok())
        .map(|s| groups::placements(&s))
        .unwrap_or_default()
}

/// The servers of each bastion group at its providers (#122), or why
/// they can't be listed: the bastion is no Node.
async fn bastion_servers(
    context: &str,
    groups: &Groups,
    now: i64,
) -> BTreeMap<String, std::result::Result<Vec<groups::BastionServer>, String>> {
    let mut out = BTreeMap::new();
    let bastions: Vec<(&String, &groups::Group)> = groups
        .iter()
        .filter(|(_, g)| g.role == groups::Role::Bastion)
        .collect();
    if bastions.is_empty() {
        return out;
    }
    let cluster = match kubectl(context, &["get", "namespace", "kube-system", "-o", "json"]).await {
        Ok(ns) => serde_json::from_str(&ns)
            .map_err(anyhow::Error::from)
            .and_then(|ns| groups::cluster_id(&ns)),
        Err(e) => Err(e),
    };
    for (name, group) in bastions {
        let listed = async {
            let cluster = cluster.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
            let mut list = Vec::new();
            let providers: std::collections::BTreeSet<&str> =
                group.providers.iter().map(|o| o.name.as_str()).collect();
            for p in providers {
                let provider = cloud::Provider::parse(p).map_err(|e| anyhow::anyhow!("{e}"))?;
                let creds = uz::vm::cloud_credentials(p)?;
                let servers = provider
                    .list_servers(&creds)
                    .await
                    .map_err(|e| anyhow::anyhow!("listing {p}'s servers: {e}"))?;
                let ips = provider
                    .list_floating_ips(&creds)
                    .await
                    .map_err(|e| anyhow::anyhow!("listing {p}'s Floating IPs: {e}"))?;
                list.extend(groups::bastion_servers(name, cluster, &servers, &ips, now));
            }
            anyhow::Ok(list)
        }
        .await;
        out.insert(name.clone(), listed.map_err(|e| format!("{e:#}")));
    }
    out
}

async fn apply(context: &str, no_tokens: bool) -> Result<()> {
    let path = path(context)?;
    let mut groups = read_groups(&path)?;
    if groups.is_empty() {
        bail!(
            "no groups in {}: write them first (see `uz kube group -h`)",
            path.display()
        );
    }
    if make_floating_ips(context, &mut groups).await? {
        check_groups(&groups)?;
        write_groups(&path, &groups)?;
        println!("wrote the Floating IPs into {}", path.display());
    }
    check_groups(&groups)?;
    let mut items = vec![
        groups::namespace(),
        groups::groups_config(&groups, ssh_public_key().as_deref()),
    ];
    let mut notes = Vec::new();
    if !no_tokens {
        let mut credentials = BTreeMap::new();
        for provider in providers_used(&groups) {
            match uz::vm::cloud_credentials(&provider) {
                Ok(creds) => {
                    credentials.insert(provider, creds);
                }
                Err(err) => notes.push(format!("no {provider} credentials delivered: {err:#}")),
            }
        }
        if notes.is_empty() {
            items.push(groups::tokens_secret(&credentials));
        }
    }
    // The admins' passkeys, for the controllers' token signer (#152).
    let oidc = groups::controllers_oidc(&groups);
    if let Some(oidc) = oidc {
        items.push(groups::passkeys_secret(oidc));
    }
    let list = json!({"apiVersion": "v1", "kind": "List", "items": items});
    kubectl_stdin(context, &["apply", "-f", "-"], &list.to_string()).await?;
    if let Some(oidc) = oidc {
        println!(
            "delivered {} admin passkey(s) to the controllers (kube-system/{})",
            oidc.passkeys.len(),
            groups::PASSKEYS_SECRET
        );
    }
    println!(
        "delivered {} group(s) to {context} ({NAMESPACE}/{CONFIG})",
        groups.len()
    );
    for note in &notes {
        eprintln!("warning: {note}; the cluster keeps the credentials it had");
    }
    if has_bastion(&groups)
        && let Err(e) = bastion(context, "apply")
    {
        eprintln!(
            "warning: the bastion's keys and settings aren't delivered ({e:#}); the autoscaler \
             can't replace the bastion until they are"
        );
    }
    for warning in groups::warnings(&groups) {
        eprintln!("warning: {warning}");
    }
    Ok(())
}

fn has_bastion(groups: &Groups) -> bool {
    groups.values().any(|g| g.role == groups::Role::Bastion)
}

/// `uz bastion apply|save` on `context` (#111): the bastion's keys and
/// settings, from the vault and the inventory, which `uz bastion` (built
/// with the daemon, which has them) delivers to the cluster or takes back.
fn bastion(context: &str, command: &str) -> Result<()> {
    let program = "uz-bastion";
    let path = uz::dispatch::resolve(program)
        .with_context(|| format!("{program} isn't installed (next to uz or on PATH)"))?;
    let status = std::process::Command::new(path)
        .args([command, "--context", context])
        .status()
        .with_context(|| format!("running {program}"))?;
    if !status.success() {
        bail!("uz bastion {command} failed");
    }
    Ok(())
}

/// Fills in each Floating IP's provider and location, and makes the ones
/// without an address at their provider (or finds one an earlier apply
/// made), never deleting one. A listed IP the provider doesn't have is a
/// warning. Says whether `groups` changed.
async fn make_floating_ips(context: &str, groups: &mut Groups) -> Result<bool> {
    let mut changed = false;
    for group in groups.values_mut() {
        let filled = group.with_ip_homes();
        if filled != *group {
            *group = filled;
            changed = true;
        }
    }
    let providers: std::collections::BTreeSet<String> = groups
        .values()
        .flat_map(|g| g.floating_ips.iter().map(|ip| ip.provider.clone()))
        .collect();
    let mut cluster: Option<String> = None;
    for provider_name in providers {
        let wanted = groups.values().any(|g| {
            g.floating_ips
                .iter()
                .any(|ip| ip.provider == provider_name && ip.ip.is_empty())
        });
        let creds = match uz::vm::cloud_credentials(&provider_name) {
            Ok(creds) => creds,
            Err(e) if wanted => {
                return Err(e.context(format!("making the {provider_name} Floating IPs")));
            }
            Err(e) => {
                eprintln!("warning: can't check the {provider_name} Floating IPs are there: {e:#}");
                continue;
            }
        };
        let p = cloud::Provider::parse(&provider_name).map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut have = p
            .list_floating_ips(&creds)
            .await
            .map_err(|e| anyhow::anyhow!("listing {provider_name}'s Floating IPs: {e}"))?;
        let names: Vec<String> = groups.keys().cloned().collect();
        for name in names {
            for i in 0..groups[&name].floating_ips.len() {
                let ip = groups[&name].floating_ips[i].clone();
                if ip.provider != provider_name {
                    continue;
                }
                if !ip.ip.is_empty() {
                    if !have.iter().any(|h| h.ip == ip.ip) {
                        eprintln!(
                            "warning: group {name}'s Floating IP {} isn't one of \
                             {provider_name}'s: its nodes can't hold it",
                            ip.ip
                        );
                    }
                    continue;
                }
                if cluster.is_none() {
                    let ns = kubectl(context, &["get", "namespace", "kube-system", "-o", "json"])
                        .await?;
                    cluster = Some(groups::cluster_id(&serde_json::from_str(&ns)?)?);
                }
                let cluster = cluster.as_deref().unwrap_or_default();
                let found =
                    groups::reusable_ip(&have, groups, cluster, &name, ip.purpose, &ip.location)
                        .cloned();
                let got = match found {
                    Some(found) => {
                        println!(
                            "group {name}: Floating IP {} for {} at {provider_name} {}, made \
                             by an earlier apply",
                            found.ip,
                            ip.purpose.name(),
                            found.location
                        );
                        found
                    }
                    None => {
                        let base = groups::ip_name(&name, ip.purpose);
                        let ip_name = (1..)
                            .map(|n| match n {
                                1 => base.clone(),
                                n => format!("{base}-{n}"),
                            })
                            .find(|candidate| !have.iter().any(|h| h.name == *candidate))
                            .unwrap_or(base);
                        let made = p
                            .create_floating_ip(
                                &creds,
                                &ip.location,
                                &ip_name,
                                &groups::ip_labels(cluster, &name, ip.purpose),
                            )
                            .await
                            .map_err(|e| {
                                anyhow::anyhow!(
                                    "making group {name}'s Floating IP for {} at \
                                     {provider_name} {}: {e}",
                                    ip.purpose.name(),
                                    ip.location
                                )
                            })?;
                        println!(
                            "group {name}: made Floating IP {} for {} at {provider_name} {}",
                            made.ip,
                            ip.purpose.name(),
                            made.location
                        );
                        have.push(made.clone());
                        made
                    }
                };
                if let Some(group) = groups.get_mut(&name) {
                    group.floating_ips[i].ip = got.ip;
                }
                changed = true;
            }
        }
    }
    Ok(changed)
}

async fn save(context: &str) -> Result<()> {
    let Some(groups) = cluster_groups(context).await? else {
        bail!("{context} has no node groups: nothing to save");
    };
    let path = path(context)?;
    write_groups(&path, &groups)?;
    println!(
        "{} group(s) of {context} in {}",
        groups.len(),
        path.display()
    );
    if has_bastion(&groups) {
        bastion(context, "save")?;
    }
    Ok(())
}

/// Where `add` puts the new node, and what it calls it.
struct Place<'a> {
    provider: Option<&'a str>,
    location: Option<&'a str>,
    name: Option<String>,
}

/// How long `add` waits for the new node to be Ready in its zone.
const JOIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

fn epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

async fn add(
    context: &str,
    group_name: &str,
    at: Place<'_>,
    release: Option<&str>,
    wait: bool,
) -> Result<()> {
    let groups = match cluster_groups(context).await? {
        Some(groups) => groups,
        None => read_groups(&path(context)?)?,
    };
    let group = groups.get(group_name).with_context(|| {
        format!(
            "{context} has no group {group_name}; the groups are: {}",
            groups.keys().cloned().collect::<Vec<_>>().join(", ")
        )
    })?;
    join::joins_as_agent(group_name, group)?;

    let nodes: Value =
        serde_json::from_str(&kubectl(context, &["get", "nodes", "-o", "json"]).await?)
            .context("reading the cluster's nodes")?;
    let now = chrono::Utc::now().timestamp();
    let members = parse_group_nodes(&nodes, now);
    let (offer, location) = join::place(group, at.provider, at.location, |p, l| {
        members
            .iter()
            .filter(|n| n.group.as_deref() == Some(group_name))
            .filter(|n| n.provider.as_deref() == Some(p) && n.location.as_deref() == Some(l))
            .count()
    })?;
    let name = match at.name {
        Some(name) => name,
        None => format!("{group_name}-{}", join::random_text(6)?),
    };
    let fits = name.len() <= 63
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !fits {
        bail!("{name:?} can't name a server and a node: up to 63 lowercase letters, digits and -");
    }
    if members.iter().any(|n| n.name == name) {
        bail!("{context} has a node called {name} already");
    }
    let cluster = join::cluster(&nodes)?;
    let cacerts = kubectl(context, &["get", "--raw", "/cacerts"]).await?;
    let ca_hash = join::ca_hash(cacerts.as_bytes());
    let release = match release {
        Some(tag) => Release::fetch(Some(tag)).await?,
        None => match published(context).await? {
            Some(build) => build,
            None => Release::fetch(None).await?,
        },
    };
    let credentials = uz::vm::cloud_credentials(&offer.name)?;
    let provider = cloud::Provider::parse(&offer.name).map_err(|e| anyhow::anyhow!("{e}"))?;

    let node = join::Node {
        name: name.clone(),
        group_name,
        group,
        provider: &offer.name,
        location: &location,
    };
    let token = Token::new()?;
    let bundle = join::bundle(&node, &cluster, &token.k3s(&ca_hash))?;
    // It calls home when its cluster does (#139).
    let callhome = match join::enroll(&enrollers(context).await, &[]).await {
        Ok(callhome) => Some(callhome),
        Err(e) => {
            println!("{name} won't call home: {e:#}");
            None
        }
    };
    let bundle = join::with_callhome(&bundle, callhome.as_ref())?;
    let user_data = join::user_data(&bundle, &release);
    let cluster_id = groups::cluster_id(&serde_json::from_str(
        &kubectl(context, &["get", "namespace", "kube-system", "-o", "json"]).await?,
    )?)?;
    let record = join::record(&token, &node, epoch(), "uz kube group add");
    kubectl_stdin(context, &["create", "-f", "-"], &record.to_string())
        .await
        .context("making the join token")?;
    let secret = token.secret_name();
    let forget = || async {
        let _ = kubectl(
            context,
            &[
                "-n",
                "kube-system",
                "delete",
                "secret",
                &secret,
                "--ignore-not-found",
            ],
        )
        .await;
    };

    let ssh_public_key = ssh_public_key();
    let spec = cloud::ServerSpec {
        provider: offer.name.clone(),
        name: name.clone(),
        server_type: offer.server_type.clone(),
        image: group.image.clone(),
        location: Some(location.clone()),
        ssh_public_key,
        user_data: Some(user_data),
        labels: join::server_labels(&cluster_id, &node),
        ..cloud::ServerSpec::default()
    };
    println!(
        "making {name}: {} {} in {location}, uzcoded {}, joining {}",
        offer.name, offer.server_type, release.tag, cluster.server
    );
    let started = std::time::Instant::now();
    let server = match provider.create_server(&credentials, &spec).await {
        Ok(server) => server,
        Err(e) => {
            forget().await;
            bail!("making {name} on {}: {e}", offer.name);
        }
    };
    let addresses = join::server_addresses(&server);
    if addresses.is_empty() {
        eprintln!(
            "warning: {} gave {name} no address yet; the controllers won't let it in \
             until its join record has one ({JOIN_ADDRESS_ANNOTATION})",
            offer.name
        );
    } else {
        let note = format!("{JOIN_ADDRESS_ANNOTATION}={}", addresses.join(","));
        kubectl(
            context,
            &[
                "-n",
                "kube-system",
                "annotate",
                "secret",
                &secret,
                &note,
                "--overwrite",
            ],
        )
        .await
        .context("writing the server's address on its join record")?;
    }
    println!(
        "{name} is made ({}); it joins on first boot",
        if addresses.is_empty() {
            "no address yet".to_string()
        } else {
            addresses.join(", ")
        }
    );
    if !wait {
        println!("follow it with: kubectl get node {name} -w");
        return Ok(());
    }
    let zone = node.zone().to_string();
    loop {
        if started.elapsed() > JOIN_TIMEOUT {
            bail!(
                "{name} isn't a Ready node in {} after {} minutes; ssh root@{} and \
                 journalctl -u uzcode -u k3s-agent",
                if zone.is_empty() {
                    "the cluster"
                } else {
                    &zone
                },
                JOIN_TIMEOUT.as_secs() / 60,
                addresses.first().map(String::as_str).unwrap_or("?")
            );
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        let out = kubectl(
            context,
            &["get", "node", &name, "--ignore-not-found", "-o", "json"],
        )
        .await;
        let Ok(out) = out else { continue };
        if out.trim().is_empty() {
            continue;
        }
        let Ok(n) = serde_json::from_str::<Value>(&out) else {
            continue;
        };
        let ready = n["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["type"] == "Ready" && c["status"] == "True");
        let placed = zone.is_empty()
            || n["metadata"]["labels"]["node-restriction.kubernetes.io/zone"].as_str()
                == Some(&zone);
        if ready && placed {
            let secs = started.elapsed().as_secs();
            println!(
                "{name} is a Ready node{} {}m{:02}s after it was made",
                if zone.is_empty() {
                    String::new()
                } else {
                    format!(" in zone {zone}")
                },
                secs / 60,
                secs % 60
            );
            return Ok(());
        }
    }
}

async fn adopt(context: &str, names: &[String], group: Option<&str>, dry_run: bool) -> Result<()> {
    let Some(groups) = cluster_groups(context).await? else {
        bail!("{context} has no node groups yet: `uz kube group apply` first");
    };
    if let Some(g) = group.filter(|g| !groups.contains_key(*g)) {
        bail!("{context} has no group {g}");
    }
    let nodes: Value =
        serde_json::from_str(&kubectl(context, &["get", "nodes", "-o", "json"]).await?)
            .context("reading the cluster's nodes")?;
    let items = nodes["items"].as_array().cloned().unwrap_or_default();
    for name in names {
        if !items.iter().any(|n| n["metadata"]["name"] == name.as_str()) {
            bail!("{context} has no node {name}");
        }
    }
    let mut left = Vec::new();
    for node in &items {
        let name = node["metadata"]["name"].as_str().unwrap_or_default();
        let labels = &node["metadata"]["labels"];
        let chosen = !names.is_empty() && names.iter().any(|n| n == name);
        if !names.is_empty() && !chosen {
            continue;
        }
        if let Some(have) = labels[groups::GROUP_LABEL].as_str() {
            if chosen {
                println!("{name} is in {have} already");
            }
            continue;
        }
        let Some(into) = group.or_else(|| groups::adoptive_group(&groups, labels)) else {
            left.push(name.to_string());
            continue;
        };
        if dry_run {
            println!("{name} would go in {into}");
            continue;
        }
        let label = format!("{}={into}", groups::GROUP_LABEL);
        kubectl(context, &["label", "node", name, &label]).await?;
        println!("{name} is in {into} now");
    }
    if !left.is_empty() {
        eprintln!(
            "no group fits {} (by zone, provider and location); name one with --group",
            left.join(", ")
        );
    }
    Ok(())
}

/// Marks nodes of a group to be replaced ([`groups::REPLACE_ANNOTATION`]):
/// the autoscaler rotates them one at a time, new before old (#102).
async fn rotate(context: &str, group: &str, only: Option<&str>) -> Result<()> {
    let Some(groups) = cluster_groups(context).await? else {
        bail!("{context} has no node groups yet: `uz kube group apply` first");
    };
    let Some(g) = groups.get(group) else {
        bail!("{context} has no group {group}");
    };
    if g.role == groups::Role::Bastion {
        bail!("the bastion is replaced on its own, without the cluster (#111)");
    }
    let nodes: Value =
        serde_json::from_str(&kubectl(context, &["get", "nodes", "-o", "json"]).await?)
            .context("reading the cluster's nodes")?;
    let members: Vec<&Value> = nodes["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|n| n["metadata"]["labels"][groups::GROUP_LABEL] == group)
        .collect();
    let chosen: Vec<&Value> = match only {
        Some(name) => {
            let n = members
                .iter()
                .copied()
                .find(|n| n["metadata"]["name"] == name)
                .with_context(|| format!("{name} is no node of {group}"))?;
            vec![n]
        }
        None => members,
    };
    if chosen.is_empty() {
        bail!("{group} has no nodes");
    }
    let note = format!("{}={}", groups::REPLACE_ANNOTATION, epoch());
    let mut marked = 0;
    for n in chosen {
        let name = n["metadata"]["name"].as_str().unwrap_or_default();
        if n["metadata"]["annotations"][groups::REPLACE_ANNOTATION].is_string() {
            println!("{name} is being rotated already");
            continue;
        }
        kubectl(context, &["annotate", "node", name, &note]).await?;
        println!("{name} is marked out of date");
        marked += 1;
    }
    if marked > 0 {
        println!(
            "the autoscaler replaces {} one at a time: {}. Follow it with `uz kube group` and \
             the events of {}/{}",
            if marked == 1 { "it" } else { "them" },
            if g.role == groups::Role::Controller {
                "a new controller joins etcd first, then the old one is drained and its member \
                 removed"
            } else {
                "a new node comes up where the old one's volumes are, and once it's Ready the old \
                 one is drained (disruption budgets respected) and deleted"
            },
            groups::NAMESPACE,
            groups::CONFIG
        );
    }
    Ok(())
}

/// A controller isn't deleted here: etcd would lose a member before a new
/// one joins. It's marked for replacement instead, and the autoscaler
/// replaces it add first (#101): a new controller joins etcd in a
/// location with none, then this one is drained, its member removed and
/// its server and Node deleted, one controller at a time.
async fn replace_controller(context: &str, name: &str, node: &Value) -> Result<()> {
    let group = node["metadata"]["labels"][groups::GROUP_LABEL]
        .as_str()
        .with_context(|| {
            format!("{name} is a controller in no group; `uz kube group adopt {name}` first")
        })?;
    if let Some(since) = node["metadata"]["annotations"][groups::REPLACE_ANNOTATION].as_str() {
        println!(
            "{name} is being replaced already (marked at {since}); follow it with `uz kube group`"
        );
        return Ok(());
    }
    let note = format!("{}={}", groups::REPLACE_ANNOTATION, epoch());
    kubectl(context, &["annotate", "node", name, &note]).await?;
    println!(
        "{name} is marked for replacement: the autoscaler brings a new controller of {group} \
         into etcd first, then drains {name}, removes its etcd member and deletes its server. \
         Follow it with `uz kube group` and the events of {}/{}",
        groups::NAMESPACE,
        groups::CONFIG
    );
    Ok(())
}

async fn remove(context: &str, name: &str, drain: bool) -> Result<()> {
    let out = kubectl(
        context,
        &["get", "node", name, "--ignore-not-found", "-o", "json"],
    )
    .await?;
    let node: Option<Value> = (!out.trim().is_empty())
        .then(|| serde_json::from_str(&out))
        .transpose()
        .context("reading the node")?;
    let label = |key: &str| {
        node.as_ref()
            .and_then(|n| n["metadata"]["labels"][key].as_str())
            .map(str::to_string)
    };
    if label(groups::CONTROL_PLANE_LABEL).is_some() {
        return replace_controller(context, name, node.as_ref().expect("labelled")).await;
    }
    let provider_name = label(groups::PROVIDER_LABEL);
    if node.is_some() {
        if drain {
            println!("draining {name}");
            kubectl(
                context,
                &[
                    "drain",
                    name,
                    "--ignore-daemonsets",
                    "--delete-emptydir-data",
                    "--timeout=10m",
                ],
            )
            .await
            .with_context(|| format!("draining {name} (--no-drain skips it)"))?;
        }
        kubectl(context, &["delete", "node", name, "--wait=false"]).await?;
        println!("{name}: node deleted");
    }
    // The node says its provider; one that's gone already is looked for
    // at every provider the groups use.
    let providers: Vec<String> = match provider_name {
        Some(p) => vec![p],
        None => match cluster_groups(context).await? {
            Some(groups) => providers_used(&groups).into_iter().collect(),
            None => vec!["hetzner".into(), "upcloud".into()],
        },
    };
    for p in &providers {
        let Ok(provider) = cloud::Provider::parse(p) else {
            continue;
        };
        let credentials = uz::vm::cloud_credentials(p)?;
        let servers = provider
            .list_servers(&credentials)
            .await
            .map_err(|e| anyhow::anyhow!("listing {p}'s servers: {e}"))?;
        if let Some(server) = servers.iter().find(|s| s.name == name) {
            // Its Floating IPs are freed, never deleted with it.
            let ips = provider
                .list_floating_ips(&credentials)
                .await
                .map_err(|e| anyhow::anyhow!("listing {p}'s Floating IPs: {e}"))?;
            for ip in ips
                .iter()
                .filter(|ip| ip.server.as_deref() == Some(server.id.as_str()))
            {
                provider
                    .unassign_floating_ip(&credentials, &ip.id)
                    .await
                    .map_err(|e| anyhow::anyhow!("taking Floating IP {} off {name}: {e}", ip.ip))?;
                println!(
                    "{name}: Floating IP {} taken off it; it stays at {p}",
                    ip.ip
                );
            }
            // UpCloud deletes a server only once it's stopped: it asks for
            // the stop and says so (409); the delete is tried again.
            let mut tries = 0;
            loop {
                match provider.delete_server(&credentials, &server.id).await {
                    Ok(()) => break,
                    Err(cloud::ProviderError::Api { status: 409, .. }) if tries < 60 => {
                        tries += 1;
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                    Err(e) => bail!("deleting {name} at {p}: {e}"),
                }
            }
            println!("{name}: server deleted at {p}");
            return Ok(());
        }
    }
    if node.is_none() {
        bail!("{context} has no node {name}, and no provider a server called that");
    }
    eprintln!(
        "note: no server called {name} at {}",
        providers.join(" or ")
    );
    Ok(())
}
