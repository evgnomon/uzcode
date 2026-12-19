// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-kube-snapshot`: `uz kube snapshot`, see [`uz::kube::snapshot`].

use anyhow::{Context, Result, bail};
use base64::Engine;
use clap::{Parser, Subcommand};
use cloud::object_storage as os;
use serde_json::Value;
use std::path::PathBuf;
use std::process::{ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uz::kube::cluster::current_context;
use uz::kube::groups::{self, CONTROLLER_JOIN, NAMESPACE, Role, groups_path, read_groups};
use uz::kube::remote::{kubectl, kubectl_json, kubectl_stdin};
use uz::kube::snapshot::{self, Bucket, Keys, SECRET, STALE_AFTER_SECS, Snapshot, VAULT_KEY, age};

/// etcd's snapshots in object storage outside the cluster (ADR-0002, #103).
///
/// Every controller takes one every hour and uploads it to the cluster's
/// bucket, which keeps a week of them. The bucket lives in
/// ~/.config/uzcode/kube/<context>/snapshots.yaml: UpCloud's object
/// storage (europe-1 unless it says otherwise), a bucket for the cluster
/// and a user that reaches that bucket alone. Its keys are in the vault
/// (etcd_snapshots.<context> of `uz secret get`) and in the cluster's
/// uz-etcd-snapshots Secret, which k3s reads.
#[derive(Parser)]
#[command(name = "uz kube snapshot", bin_name = "uz kube snapshot", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT", global = true)]
    context: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

const EXAMPLES: &str = "Examples:
  uz kube snapshot apply     make the bucket, keep its keys, deliver them, take one
  uz kube snapshot           the snapshots in the bucket, the newest last
  uz kube snapshot now       take one now
  uz kube snapshot verify    restore the newest into a throwaway server";

#[derive(Subcommand)]
enum Command {
    /// The snapshots in the bucket, oldest first, and how old the newest
    /// is. Read from the bucket itself, so it works without the cluster.
    List,
    /// Make what snapshots.yaml says (writing it first, with UpCloud's
    /// europe-1, when it isn't there): the object storage service, the
    /// cluster's bucket and a user that reaches only that bucket, through
    /// UpCloud's API (UPCLOUD_TOKEN or the vault, as `uz vm` finds it).
    /// The user's keys come from the vault, else the cluster, else a new
    /// pair, and go to both: the vault, and the uz-etcd-snapshots Secret
    /// k3s reads. Then take a snapshot, to show it all works.
    Apply {
        /// Don't take a snapshot at the end.
        #[arg(long)]
        no_snapshot: bool,
    },
    /// Take the keys the cluster has into the vault, and its endpoint into
    /// snapshots.yaml.
    Save,
    /// Have a controller take a snapshot now and upload it (an `on-demand`
    /// one, which the hourly ones don't count against).
    Now,
    /// Restore a snapshot into a throwaway cluster: a new server takes it
    /// from the bucket with the cluster's server token, comes up with no
    /// kubelet (so nothing the snapshot holds runs anywhere), shows it
    /// has the cluster's namespaces, nodes and Secrets, and is deleted.
    Verify {
        /// The snapshot [default: the newest].
        #[arg(long)]
        snapshot: Option<String>,
        /// Where the server goes.
        #[arg(long, default_value = "upcloud")]
        provider: String,
        #[arg(long, default_value = "fi-hel2")]
        location: String,
        #[arg(long, default_value = "2xCPU-4GB")]
        server_type: String,
        /// Leave the server running afterwards, to look around.
        #[arg(long)]
        keep: bool,
    },
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("etcd's snapshots in object storage outside the cluster");
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(cli)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz kube snapshot: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    // The providers' APIs, the bucket and the supervisor go over rustls.
    let _ = rustls_graviola::default_provider().install_default();
    let context = cli.context.map_or_else(current_context, Ok)?;
    match cli.command.unwrap_or(Command::List) {
        Command::List => list(&context).await,
        Command::Apply { no_snapshot } => apply(&context, !no_snapshot).await,
        Command::Save => save(&context).await,
        Command::Now => now(&context).await.map(|_| ()),
        Command::Verify {
            snapshot,
            provider,
            location,
            server_type,
            keep,
        } => {
            let at = Throwaway {
                provider,
                location,
                server_type,
                keep,
            };
            verify(&context, snapshot.as_deref(), &at).await
        }
    }
}

fn home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// The bucket of `context` as snapshots.yaml says.
fn bucket(context: &str) -> Result<Bucket> {
    let path = snapshot::path(&home()?, context);
    snapshot::read(&path)?.with_context(|| {
        format!(
            "{} isn't there: `uz kube snapshot apply` sets the bucket up",
            path.display()
        )
    })
}

/// The default store, where the bucket's keys are kept.
fn vault() -> Result<uz::secret::Store> {
    uz::secret::Store::open("")
}

/// The keys the vault has for `context`; an error when it can't be read.
fn vault_keys(context: &str) -> Result<Option<Keys>> {
    let store = vault()?;
    if !store.secret_file.is_file() {
        return Ok(None);
    }
    let all = store.get()?;
    Ok(uz::secret::field(&all, &format!("{VAULT_KEY}.{context}")).and_then(Keys::from_vault))
}

/// Puts `keys` in the vault; whether they weren't there yet.
fn keep_in_vault(context: &str, keys: &Keys) -> Result<bool> {
    vault()?.set(&format!("{VAULT_KEY}.{context}"), keys.to_vault())
}

/// The cluster's Secret: its keys and endpoint, `None` when there's none.
async fn cluster_keys(context: &str) -> Result<Option<(Keys, String)>> {
    let out = kubectl(
        context,
        &[
            "-n",
            "kube-system",
            "get",
            "secret",
            SECRET,
            "--ignore-not-found",
            "-o",
            "json",
        ],
    )
    .await?;
    if out.trim().is_empty() {
        return Ok(None);
    }
    Ok(snapshot::from_secret(&serde_json::from_str(&out)?))
}

/// The keys to reach the bucket with: the environment's, the cluster's,
/// or, when the cluster has none or can't be reached (a lost control
/// plane), the vault's. The cluster comes before the vault so reading the
/// snapshots doesn't ask for a GPG card.
async fn keys(context: &str) -> Result<Keys> {
    if let Some(k) = Keys::from_env() {
        return Ok(k);
    }
    match cluster_keys(context).await {
        Ok(Some((k, _))) => return Ok(k),
        Ok(None) => {}
        Err(e) => eprintln!("note: the cluster can't be read ({e:#}); taking the vault's keys"),
    }
    match vault_keys(context)? {
        Some(k) => Ok(k),
        None => bail!(
            "no keys for the bucket in the vault ({VAULT_KEY}.{context}) or the cluster \
             (kube-system/{SECRET}): `uz kube snapshot apply` makes them"
        ),
    }
}

fn store(bucket: &Bucket, keys: &Keys) -> Result<uz::fs::Store> {
    if bucket.endpoint.is_empty() {
        bail!("the bucket has no endpoint yet: `uz kube snapshot apply` writes it in");
    }
    Ok(
        uz::fs::Store::new(&bucket.endpoint, &keys.access_key, &keys.secret_key)
            .in_region(&bucket.region),
    )
}

/// The snapshots in the bucket, oldest first.
async fn snapshots(bucket: &Bucket, keys: &Keys) -> Result<Vec<Snapshot>> {
    let prefix = if bucket.folder.is_empty() {
        String::new()
    } else {
        format!("{}/", bucket.folder.trim_matches('/'))
    };
    let listing = store(bucket, keys)?
        .list(&bucket.bucket, &prefix, true)
        .await
        .with_context(|| format!("listing the {} bucket", bucket.bucket))?;
    let objects: Vec<(String, u64)> = listing
        .objects
        .into_iter()
        .map(|o| (o.key, o.size))
        .collect();
    Ok(snapshot::snapshots(&objects, &bucket.folder))
}

async fn list(context: &str) -> Result<()> {
    let bucket = bucket(context)?;
    let keys = keys(context).await?;
    let found = snapshots(&bucket, &keys).await?;
    let now = now_secs();
    if found.is_empty() {
        println!("no snapshots in {} yet", bucket.bucket);
        return Ok(());
    }
    let width = found.iter().map(|s| s.name.len()).max().unwrap_or(4);
    println!("{:width$}  {:22}  {:>9}  AGE", "NAME", "NODE", "SIZE");
    for s in &found {
        println!(
            "{:width$}  {:22}  {:>9}  {}{}",
            s.name,
            s.node,
            uz::fs::human(s.size),
            age(now.saturating_sub(s.taken)),
            if s.scheduled { "" } else { "  (by hand)" }
        );
    }
    let newest = found
        .last()
        .map(|s| now.saturating_sub(s.taken))
        .unwrap_or(0);
    println!(
        "\n{} snapshots in {}/{}; the newest is {} old{}",
        found.len(),
        bucket.endpoint,
        bucket.bucket,
        age(newest),
        if newest > STALE_AFTER_SECS {
            ": too old, the hourly ones aren't landing"
        } else {
            ""
        }
    );
    Ok(())
}

/// How many controllers the cluster keeps: its controllers' group's size,
/// else the control-plane nodes it has.
async fn controllers(context: &str) -> Result<usize> {
    let groups = read_groups(&groups_path(&home()?, context))?;
    if let Some(n) = groups
        .values()
        .find(|g| g.role == Role::Controller)
        .and_then(|g| g.size.or(g.max))
    {
        return Ok(n as usize);
    }
    let nodes = kubectl_json(
        context,
        &[
            "get",
            "nodes",
            "-l",
            &format!("{}=true", groups::CONTROL_PLANE_LABEL),
        ],
    )
    .await?;
    Ok(nodes["items"].as_array().map_or(0, Vec::len))
}

async fn apply(context: &str, take_one: bool) -> Result<()> {
    let path = snapshot::path(&home()?, context);
    let mut bucket = match snapshot::read(&path)? {
        Some(b) => b,
        None => {
            let b = Bucket::default_for(context);
            snapshot::write(&path, &b)?;
            println!(
                "wrote {}: {} {} bucket {}",
                path.display(),
                b.provider,
                b.region,
                b.bucket
            );
            b
        }
    };
    let creds = uz::vm::cloud_credentials(&bucket.provider)?;

    // The service, once for the account.
    let mut service = match os::find_service(&creds, &bucket.service).await? {
        Some(s) => s,
        None => {
            println!(
                "making the {} object storage in {}...",
                bucket.service, bucket.region
            );
            os::create_service(&creds, &bucket.service, &bucket.region).await?
        }
    };
    let started = Instant::now();
    while service.state != "running" || service.endpoint.is_none() {
        if started.elapsed() > Duration::from_secs(900) {
            bail!(
                "the {} object storage is still {:?} after 15 minutes",
                service.name,
                service.state
            );
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
        service = os::service(&creds, &service.uuid).await?;
    }
    if service.region != bucket.region {
        bail!(
            "the {} object storage is in {}, and snapshots.yaml says {}",
            service.name,
            service.region,
            bucket.region
        );
    }
    let endpoint = service.endpoint.clone().unwrap_or_default();
    if bucket.endpoint != endpoint {
        bucket.endpoint = endpoint;
        snapshot::write(&path, &bucket)?;
        println!("{}: endpoint {}", path.display(), bucket.endpoint);
    }

    // The cluster's bucket, and its user.
    if !os::buckets(&creds, &service.uuid)
        .await?
        .contains(&bucket.bucket)
    {
        os::create_bucket(&creds, &service.uuid, &bucket.bucket).await?;
        println!("made the bucket {}", bucket.bucket);
    }
    let username = bucket.user();
    let user = os::users(&creds, &service.uuid)
        .await?
        .into_iter()
        .find(|u| u.username == username);
    let user = match user {
        Some(u) => u,
        None => {
            os::create_user(&creds, &service.uuid, &username).await?;
            println!("made the user {username}");
            os::User {
                username: username.clone(),
                access_keys: Vec::new(),
            }
        }
    };
    os::put_user_policy(
        &creds,
        &service.uuid,
        &username,
        "etcd-snapshots",
        &os::bucket_policy(&bucket.bucket),
    )
    .await?;

    // Its keys: one the user has, from wherever they're kept, else new.
    let in_vault = match vault_keys(context) {
        Ok(k) => Some(k),
        Err(e) => {
            eprintln!("note: the vault can't be opened ({e:#})");
            None
        }
    };
    let in_cluster = cluster_keys(context).await?.map(|(k, _)| k);
    let known = [Keys::from_env(), in_vault.clone().flatten(), in_cluster]
        .into_iter()
        .flatten()
        .find(|k| user.access_keys.contains(&k.access_key));
    let keys = match known {
        Some(k) => k,
        None => {
            let made = os::create_access_key(&creds, &service.uuid, &username).await?;
            println!("made a new access key for {username}");
            Keys {
                access_key: made.id,
                secret_key: made.secret,
            }
        }
    };
    match &in_vault {
        Some(have) if have.as_ref() == Some(&keys) => {}
        Some(_) => match keep_in_vault(context, &keys) {
            Ok(_) => println!("the keys are in the vault ({VAULT_KEY}.{context})"),
            Err(e) => eprintln!("note: the keys couldn't go in the vault ({e:#})"),
        },
        None => eprintln!(
            "note: the keys are only in the cluster's Secret until the vault opens; \
             `uz kube snapshot apply` or `save` puts them there then"
        ),
    }

    // Delivered to the cluster, where k3s reads them on every snapshot.
    let retention = snapshot::retention(controllers(context).await?, bucket.keep_days);
    let manifest = snapshot::secret(&bucket, &keys, retention);
    kubectl_stdin(context, &["apply", "-f", "-"], &manifest.to_string()).await?;
    println!(
        "kube-system/{SECRET}: {}/{}, keeping {retention} snapshots ({} days of each controller's hourly ones)",
        bucket.endpoint, bucket.bucket, bucket.keep_days
    );

    // The keys work, and only these are left.
    let started = Instant::now();
    loop {
        match snapshots(&bucket, &keys).await {
            Ok(_) => break,
            Err(e) if started.elapsed() < Duration::from_secs(120) => {
                eprintln!("waiting for the keys to work ({e:#})");
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            Err(e) => return Err(e).context("the bucket doesn't take the keys"),
        }
    }
    for old in user.access_keys.iter().filter(|id| **id != keys.access_key) {
        os::delete_access_key(&creds, &service.uuid, &username, old).await?;
        println!("deleted {username}'s old access key {old}");
    }

    if take_one {
        let made = now(context).await?;
        let found = snapshots(&bucket, &keys).await?;
        if !made
            .iter()
            .any(|m| found.iter().any(|s| s.name.starts_with(m.as_str())))
        {
            bail!(
                "the snapshot was taken but isn't in the bucket; see k3s's log on the controller"
            );
        }
        println!("{} snapshots in the bucket now", found.len());
    }
    Ok(())
}

async fn save(context: &str) -> Result<()> {
    let Some((keys, endpoint)) = cluster_keys(context).await? else {
        bail!("the cluster has no kube-system/{SECRET}");
    };
    if keep_in_vault(context, &keys)? {
        println!("the cluster's keys are in the vault now ({VAULT_KEY}.{context})");
    } else {
        println!("the vault has the cluster's keys already");
    }
    let path = snapshot::path(&home()?, context);
    let mut bucket = snapshot::read(&path)?.unwrap_or_else(|| Bucket::default_for(context));
    if bucket.endpoint != endpoint && !endpoint.is_empty() {
        bucket.endpoint = endpoint;
        snapshot::write(&path, &bucket)?;
        println!("{}: endpoint {}", path.display(), bucket.endpoint);
    }
    Ok(())
}

/// The cluster's server token, from what its controllers keep for the
/// next one (#101).
async fn server_token(context: &str) -> Result<String> {
    let secret = kubectl_json(
        context,
        &["-n", NAMESPACE, "get", "secret", CONTROLLER_JOIN],
    )
    .await
    .with_context(|| format!("reading the server token from {NAMESPACE}/{CONTROLLER_JOIN}"))?;
    secret["data"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(_, v)| {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(v.as_str()?)
                .ok()?;
            let join: Value = serde_json::from_slice(&raw).ok()?;
            join["token"]
                .as_str()
                .filter(|t| !t.is_empty())
                .map(str::to_string)
        })
        .next()
        .with_context(|| {
            format!("no controller keeps the server token in {NAMESPACE}/{CONTROLLER_JOIN}")
        })
}

/// The API's address and CA, as the kubeconfig has them for `context`.
async fn api(context: &str) -> Result<(String, Vec<u8>)> {
    let out = kubeconfig(context).await?;
    let config: Value = serde_json::from_str(&out)?;
    let cluster = &config["clusters"][0]["cluster"];
    let server = cluster["server"]
        .as_str()
        .context("the kubeconfig names no server")?
        .trim_end_matches('/')
        .to_string();
    let ca = base64::engine::general_purpose::STANDARD
        .decode(
            cluster["certificate-authority-data"]
                .as_str()
                .unwrap_or_default(),
        )
        .context("the kubeconfig's CA")?;
    Ok((server, ca))
}

/// Has the controller kubectl reaches take a snapshot now, the way `k3s
/// etcd-snapshot save` asks its own server: the names it took.
async fn now(context: &str) -> Result<Vec<String>> {
    let (server, ca) = api(context).await?;
    let password = snapshot::server_password(&server_token(context).await?)?;
    let client = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&ca).context("the API's CA")?])
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(600))
        .build()?;
    println!("taking a snapshot on the controller at {server}...");
    let reply = client
        .post(format!("{server}/db/snapshot"))
        .basic_auth("server", Some(password))
        .json(&snapshot::save_request())
        .send()
        .await
        .with_context(|| format!("asking {server} for a snapshot"))?;
    let status = reply.status();
    let body = reply.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!(
            "{server} didn't take the snapshot (HTTP {status}): {}",
            body.trim()
        );
    }
    let result: Value = serde_json::from_str(&body).unwrap_or_default();
    // Each name once, though it's both on the controller's disk and in the
    // bucket.
    let mut made: Vec<String> = result["created"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n.as_str().map(str::to_string))
        .collect();
    made.dedup();
    if made.is_empty() {
        bail!("{server} took no snapshot: {}", body.trim());
    }
    for name in &made {
        println!("took {name}");
    }
    Ok(made)
}

/// Where `verify` makes its throwaway server.
struct Throwaway {
    provider: String,
    location: String,
    server_type: String,
    keep: bool,
}

async fn verify(context: &str, name: Option<&str>, at: &Throwaway) -> Result<()> {
    let bucket = bucket(context)?;
    let keys = keys(context).await?;
    let found = snapshots(&bucket, &keys).await?;
    let chosen = match name {
        Some(n) => found
            .iter()
            .find(|s| s.name == n || s.name.strip_suffix(".zip") == Some(n))
            .with_context(|| format!("no snapshot {n} in {}", bucket.bucket))?,
        None => found
            .last()
            .with_context(|| format!("no snapshots in {} to restore", bucket.bucket))?,
    };
    let token = server_token(context).await?;
    let version = kubectl(
        context,
        &[
            "get",
            "nodes",
            "-l",
            &format!("{}=true", groups::CONTROL_PLANE_LABEL),
            "-o",
            "jsonpath={.items[0].status.nodeInfo.kubeletVersion}",
        ],
    )
    .await?
    .trim()
    .to_string();
    println!(
        "restoring {} ({} old, from {}) at k3s {version}",
        chosen.name,
        age(now_secs().saturating_sub(chosen.taken)),
        chosen.node
    );

    let provider = cloud::Provider::parse(&at.provider)?;
    let creds = uz::vm::cloud_credentials(&at.provider)?;
    let key_path = home()?.join(".ssh/id_ed25519.pub");
    let ssh_key = std::fs::read_to_string(&key_path)
        .with_context(|| format!("reading {}", key_path.display()))?;
    let spec = cloud::ServerSpec {
        provider: at.provider.clone(),
        name: format!("snapshot-verify-{}", now_secs()),
        server_type: at.server_type.clone(),
        image: groups::DEFAULT_IMAGE.into(),
        location: Some(at.location.clone()),
        ssh_public_key: Some(ssh_key.trim().to_string()),
        labels: [(PURPOSE_LABEL.to_string(), PURPOSE.to_string())].into(),
        ..Default::default()
    };
    // Throwaways an earlier run left (interrupted, or --keep) go first.
    let label: cloud::Labels = [(PURPOSE_LABEL.to_string(), PURPOSE.to_string())].into();
    for old in provider.list_servers_labeled(&creds, &label).await? {
        delete(&provider, &creds, &old.id).await?;
        println!("deleted {}, left by an earlier run", old.name);
    }
    let server = provider.create_server(&creds, &spec).await?;
    println!("made {} ({} {})", spec.name, at.provider, at.location);
    let outcome = restore_on(
        &provider, &creds, &server.id, &bucket, &keys, chosen, &token, &version,
    )
    .await;
    match &outcome {
        Ok(seen) => println!("{seen}"),
        Err(e) => eprintln!("the restore failed: {e:#}"),
    }
    if at.keep {
        println!("left {} running (--keep)", spec.name);
    } else {
        delete(&provider, &creds, &server.id).await?;
        println!("deleted {}", spec.name);
    }
    outcome.context("the restore failed")?;
    println!("{} restores: a cluster comes back from it", chosen.name);
    Ok(())
}

/// What the throwaway servers carry, so a later run finds and deletes them.
const PURPOSE_LABEL: &str = "uzcode-purpose";
const PURPOSE: &str = "snapshot-verify";

/// Deletes a server, waiting for UpCloud to stop it first.
async fn delete(provider: &cloud::Provider, creds: &Value, id: &str) -> Result<()> {
    let started = Instant::now();
    loop {
        match provider.delete_server(creds, id).await {
            Ok(()) => return Ok(()),
            Err(_) if started.elapsed() < Duration::from_secs(300) => {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Err(e) => return Err(e).context("deleting the throwaway server"),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn restore_on(
    provider: &cloud::Provider,
    creds: &Value,
    id: &str,
    bucket: &Bucket,
    keys: &Keys,
    chosen: &Snapshot,
    token: &str,
    version: &str,
) -> Result<String> {
    // Its address, once the provider gives it, and ssh, once it's up.
    let started = Instant::now();
    let ip = loop {
        let servers = provider.list_servers(creds).await?;
        if let Some(ip) = servers
            .iter()
            .find(|s| s.id == id)
            .and_then(|s| s.public_ip4.clone())
        {
            break ip;
        }
        if started.elapsed() > Duration::from_secs(300) {
            bail!("the server has no address after 5 minutes");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    };
    loop {
        if ssh(&ip, "true", "").await.is_ok() {
            break;
        }
        if started.elapsed() > Duration::from_secs(600) {
            bail!("no ssh to {ip} after 10 minutes");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    println!("{ip} is up; restoring...");
    let script = restore_script(bucket, chosen, version);
    let secrets = format!("{token}\n{}\n{}\n", keys.access_key, keys.secret_key);
    ssh(&ip, &script, &secrets).await
}

/// What the throwaway server runs, its secrets (token, access key, secret
/// key) on stdin so they're never in a command line. The restore takes
/// the snapshot from the bucket; then k3s starts on it with no agent, so
/// no kubelet runs anything the snapshot holds (the autoscaler with the
/// providers' tokens least of all), and the bucket is left out of its
/// config, so nothing prunes it.
fn restore_script(bucket: &Bucket, chosen: &Snapshot, version: &str) -> String {
    let folder = if bucket.folder.is_empty() {
        String::new()
    } else {
        format!("etcd-s3-folder: {}\n", bucket.folder)
    };
    format!(
        r#"set -eu
umask 077
read -r TOKEN; read -r AK; read -r SK
mkdir -p /etc/rancher/k3s
base() {{
  printf 'token: "%s"\ndisable-agent: true\ndisable-scheduler: true\ndisable-cloud-controller: true\ndisable-helm-controller: true\netcd-disable-snapshots: true\nsecrets-encryption: true\nwrite-kubeconfig-mode: "0600"\n' "$TOKEN"
}}
{{ base; printf 'etcd-s3: true\netcd-s3-endpoint: "{endpoint}"\netcd-s3-region: "{region}"\netcd-s3-bucket: "{bucket}"\n{folder}etcd-s3-access-key: "%s"\netcd-s3-secret-key: "%s"\n' "$AK" "$SK"; }} > /etc/rancher/k3s/config.yaml
curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION='{version}' INSTALL_K3S_SKIP_START=true INSTALL_K3S_SKIP_ENABLE=true sh - >/dev/null
k3s server --cluster-reset --cluster-reset-restore-path='{name}' >/var/log/k3s-restore.log 2>&1 || {{ tail -20 /var/log/k3s-restore.log; exit 1; }}
base > /etc/rancher/k3s/config.yaml
systemctl start k3s
for i in $(seq 120); do k3s kubectl get --raw /readyz >/dev/null 2>&1 && break; sleep 5; done
k3s kubectl get --raw /readyz >/dev/null
echo "namespaces: $(k3s kubectl get namespaces -o name | wc -l) ($(k3s kubectl get namespaces -o name | sed 's,namespace/,,' | tr '\n' ' '))"
echo "nodes:      $(k3s kubectl get nodes -o name | sed 's,node/,,' | tr '\n' ' ')"
echo "secrets:    $(k3s kubectl get secrets -A -o name | wc -l), read and decrypted"
"#,
        endpoint = bucket.endpoint,
        region = bucket.region,
        bucket = bucket.bucket,
        name = chosen.name,
    )
}

/// Runs `script` as root on `ip`, `input` on its stdin: its output.
async fn ssh(ip: &str, script: &str, input: &str) -> Result<String> {
    use tokio::io::AsyncWriteExt;
    // The script goes as the command; stdin carries the secrets.
    let mut child = tokio::process::Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ConnectTimeout=10",
            &format!("root@{ip}"),
            &format!("sh -c {}", shell_quote(script)),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("running ssh")?;
    let mut stdin = child.stdin.take().expect("stdin is piped");
    stdin.write_all(input.as_bytes()).await?;
    drop(stdin);
    let out = child.wait_with_output().await?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() {
        bail!(
            "on {ip}: {}{}",
            String::from_utf8_lossy(&out.stderr).trim(),
            if text.is_empty() {
                String::new()
            } else {
                format!("\n{text}")
            }
        );
    }
    Ok(text)
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// kubectl's view of the kubeconfig, for one context.
async fn kubeconfig(context: &str) -> Result<String> {
    let out = tokio::process::Command::new("kubectl")
        .args([
            "config",
            "view",
            "--raw",
            "--minify",
            "--context",
            context,
            "-o",
            "json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .context("running kubectl")?;
    if !out.status.success() {
        bail!(
            "kubectl config view: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
