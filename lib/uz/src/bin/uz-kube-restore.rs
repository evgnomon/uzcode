// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-kube-restore`: `uz kube restore`, see [`uz::kube::restore`].

use anyhow::{Context, Result, bail};
use clap::Parser;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uz::flag;
use uz::kube::bucket;
use uz::kube::cluster::current_context;
use uz::kube::etcd;
use uz::kube::groups;
use uz::kube::join::{self, Release};
use uz::kube::kit::{self, CLUSTER, ETCD_IN_KIT, IN_KIT, OUTSIDE, Part};
use uz::kube::remote::{kubectl, kubectl_json};
use uz::kube::restore::{self, KUBECTL, KeyPair, Target};
use uz::kube::snapshot::{self, Bucket, Keys, Snapshot, age};

/// Bring a cluster back whose controllers are all gone, from its newest
/// etcd snapshot (#126).
///
/// It reads the snapshot first and says which cluster that is, and refuses
/// while any controller of it is still there. Then it makes one controller
/// at the group's provider, resets etcd from the snapshot on it, and moves
/// the API's Floating IP there: the cluster keeps its identity, its API
/// address and who may reach it, so your kubeconfig works as it is. The
/// autoscaler, which is in the snapshot, brings back the other controllers
/// and the groups. What was written after the snapshot is lost.
///
/// The server token comes from the recovery kit
/// (~/.config/uzcode/kube/<context>/kit, see `uz kube kit`), the newest in
/// its bucket when that can be reached. The kit opens with your passphrase,
/// or with the offline key.
#[derive(Parser)]
#[command(name = "uz kube restore", bin_name = "uz kube restore", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT")]
    context: Option<String>,

    /// The snapshot [default: the newest in the bucket] (also
    /// UZ_RESTORE_SNAPSHOT, or restore_snapshot: under uz: in config.yaml).
    #[arg(long, value_name = "NAME")]
    snapshot: Option<String>,

    /// The kit's offline key's file, instead of the passphrase (also
    /// UZ_KIT_KEY, or kit_key:).
    #[arg(long, value_name = "FILE")]
    key: Option<String>,

    /// Where the new controller goes, one of its group's locations
    /// [default: the first with room] (also UZ_RESTORE_LOCATION, or
    /// restore_location:).
    #[arg(long, value_name = "LOCATION")]
    location: Option<String>,

    /// Say what would come back and whether it can, and make nothing (also
    /// UZ_RESTORE_DRY_RUN=1, or restore_dry_run: true).
    #[arg(long)]
    dry_run: bool,

    /// Return once the API is back, without waiting for the other
    /// controllers and groups (also UZ_RESTORE_NO_WAIT=1, or
    /// restore_no_wait: true).
    #[arg(long)]
    no_wait: bool,

    /// Don't ask before making the controller (also UZ_YES=1, or
    /// yes: true).
    #[arg(short, long)]
    yes: bool,
}

const EXAMPLES: &str = "Examples:
  uz kube restore --dry-run    which cluster would come back, and whether it can
  uz kube restore              bring it back
  uz kube restore --key /media/me/usb/core-kit.key
                               the same, with the kit's offline key";

/// How long nodes that joined through the old controllers get to come back
/// by themselves.
const RETURN_WITHIN: Duration = Duration::from_secs(180);
/// How long the autoscaler gets to bring everything back.
const ALL_WITHIN: Duration = Duration::from_secs(45 * 60);

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("bring a cluster back whose controllers are all gone");
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(cli)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz kube restore: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

fn took(since: Instant) -> String {
    let secs = since.elapsed().as_secs();
    format!("{}m {:02}s", secs / 60, secs % 60)
}

async fn run(cli: Cli) -> Result<()> {
    let _ = rustls_graviola::default_provider().install_default();
    let context = cli.context.map_or_else(current_context, Ok)?;
    let home = PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?);
    let wanted = flag::value(cli.snapshot, "--restore-snapshot");
    let key = flag::value(cli.key, "--kit-key").map(PathBuf::from);
    let location = flag::value(cli.location, "--restore-location");

    // What comes back, read before anything is made.
    let (inside, outside) = open_kit(&kit::dir(&home, &context), key.as_deref()).await?;
    let bucket = the_bucket(&home, &context, &inside).await?;
    let read = Keys::read_from_env()
        .or_else(|| {
            outside
                .values
                .get(ETCD_IN_KIT)
                .and_then(|v| Keys::from_vault(&serde_json::json!(v)))
        })
        .with_context(|| {
            format!(
                "the kit has no key that reads the snapshots ({ETCD_IN_KIT}), nor do {} and {}",
                snapshot::READ_ACCESS_KEY_ENV,
                snapshot::READ_SECRET_KEY_ENV
            )
        })?;
    let chosen = choose(&bucket, &read, wanted.as_deref()).await?;
    let mut bytes = Vec::new();
    bucket::store(&bucket, &read)?
        .get(&bucket.bucket, &chosen.key, &mut bytes)
        .await
        .with_context(|| format!("downloading {}", chosen.name))?;
    let contents = etcd::read(&bytes).with_context(|| format!("reading {}", chosen.name))?;
    let target = Target::of(&contents, &inside)?;
    println!(
        "snapshot     {}, {} old: what was written since is lost\n{}",
        chosen.name,
        age(now().saturating_sub(chosen.taken)),
        target.describe(&context)
    );

    // Never beside a controller that's still there.
    let mut creds = BTreeMap::new();
    for provider in target.providers() {
        let c = credentials(&provider, &inside, &outside).with_context(|| {
            format!("without {provider}'s word there's no telling whether a controller is left")
        })?;
        creds.insert(provider, c);
    }
    let api = api_addresses(&context, &target).await;
    gone(&target, &creds, &api).await?;
    let places = target.places(location.as_deref())?;
    let groups = groups::groups_from_config(&serde_json::json!({
        "data": contents.configmaps.get(&format!("{}/{}", groups::NAMESPACE, groups::CONFIG))
    }))?;
    if cli.dry_run || flag::on(&[], "--restore-dry-run") {
        println!("every controller is gone: it can be restored (nothing made, --dry-run)");
        return Ok(());
    }
    if !(cli.yes || flag::on(&[], "--yes")) {
        confirm(&context, &target)?;
    }

    let started = Instant::now();
    let release = match &target.release {
        Some(r) => r.clone(),
        None => Release::fetch(None).await?,
    };
    // Asked again: someone may have started one while this waited.
    gone(&target, &creds, &api).await?;
    let made = make(&target, &creds, &places).await?;
    if let Err(e) = bring_up(&made, &target, &release, &chosen, &bytes).await {
        eprintln!("the restore failed; deleting {}", made.server.name);
        delete(&made, &creds).await?;
        return Err(e);
    }
    println!("{}: the API is up on {}", took(started), made.server.name);

    // From here on it's the cluster: nothing below takes it down again.
    move_api(&made, &target, &creds).await?;
    match kubectl(&context, &["get", "--raw", "/readyz"]).await {
        Ok(_) => println!("{}: kubectl reaches it as before", took(started)),
        Err(e) => println!(
            "{}: kubectl doesn't reach it from here ({e:#})",
            took(started)
        ),
    }
    hand_over(&made).await?;
    made.ssh(&restore::tidy(), b"")
        .await
        .context("taking the restore's own keys off the controller")?;
    if cli.no_wait || flag::on(&[], "--restore-no-wait") {
        println!("the autoscaler brings back the rest: `uz kube group` shows how far it is");
        return Ok(());
    }
    follow(&context, &groups, started).await
}

/// The kit's two parts: the newest cluster part in its bucket, else the one
/// beside the user's config.
async fn open_kit(dir: &Path, key: Option<&Path>) -> Result<(Part, Part)> {
    let settings = kit::read_settings(dir)?.with_context(|| {
        format!(
            "{} isn't there. The recovery kit has the cluster's server token, without which no \
             snapshot opens (`uz kube kit`)",
            dir.display()
        )
    })?;
    let key = kit::private_key(dir, key)?;
    // The keys it has can come from the environment and the local kit.
    let outside = if dir.join(OUTSIDE).exists() {
        kit::open_part(dir, OUTSIDE, &key)?
    } else {
        Part::default()
    };
    let newest = async {
        let read = outside
            .values
            .get(IN_KIT)
            .and_then(|v| Keys::from_vault(&serde_json::json!(v)))
            .context("no key for the kits' bucket")?;
        let objects = bucket::objects(&settings.bucket, &read).await?;
        let (name, _) = kit::newest(&objects).context("no kit in the bucket")?;
        let mut sealed = Vec::new();
        bucket::store(&settings.bucket, &read)?
            .get(&settings.bucket.bucket, &name, &mut sealed)
            .await?;
        kit::open(&sealed, &key)
    };
    let inside = match newest.await {
        Ok(part) => part,
        Err(e) => {
            eprintln!("note: taking the kit in {} ({e:#})", dir.display());
            kit::open_part(dir, CLUSTER, &key)?
        }
    };
    println!(
        "kit          {} old",
        age(now().saturating_sub(inside.made))
    );
    Ok((inside, outside))
}

/// The snapshots' bucket: as snapshots.yaml says, else as the kit's copy of
/// the Secret the controllers wrote with does.
async fn the_bucket(home: &Path, context: &str, kit: &Part) -> Result<Bucket> {
    let path = snapshot::path(home, context);
    if let Some(bucket) = snapshot::read(&path)? {
        return Ok(bucket);
    }
    let secret = kit
        .values
        .get(&format!("kube-system/{}", snapshot::SECRET))
        .with_context(|| {
            format!(
                "neither {} nor the kit says where the snapshots are",
                path.display()
            )
        })?;
    let get = |k: &str| secret.get(k).cloned().unwrap_or_default();
    Ok(Bucket {
        region: get("etcd-s3-region"),
        bucket: get("etcd-s3-bucket"),
        folder: get("etcd-s3-folder"),
        endpoint: get("etcd-s3-endpoint"),
        ..Bucket::default_for(context)
    })
}

async fn choose(bucket: &Bucket, read: &Keys, name: Option<&str>) -> Result<Snapshot> {
    let objects = bucket::objects(bucket, read).await?;
    let mut found = snapshot::snapshots(&objects, &bucket.folder);
    match name {
        Some(n) => found
            .into_iter()
            .find(|s| s.name == n || s.name.strip_suffix(".zip") == Some(n))
            .with_context(|| format!("no snapshot {n} in {}", bucket.bucket)),
        None => found
            .pop()
            .with_context(|| format!("no snapshots in {}", bucket.bucket)),
    }
}

/// A provider's credentials: the user's, else the ones in the kit.
fn credentials(provider: &str, inside: &Part, outside: &Part) -> Result<Value> {
    let mine = uz::vm::cloud_credentials(provider);
    let Err(e) = mine else { return mine };
    let tokens = format!("{}/{}", groups::NAMESPACE, groups::TOKENS);
    let kept = inside
        .values
        .get(&tokens)
        .and_then(|v| v.get(provider))
        .and_then(|text| serde_json::from_str(text).ok());
    let mine = outside
        .values
        .get(provider)
        .and_then(|v| v.get("prod"))
        .map(|token| serde_json::json!({ "apiKey": token }));
    kept.or(mine).ok_or(e)
}

/// Where kubectl finds the API: the group's Floating IPs, and the address
/// in the kubeconfig.
async fn api_addresses(context: &str, target: &Target) -> Vec<(String, u16)> {
    let mut found: Vec<(String, u16)> = target.api_ips().into_iter().map(|ip| (ip, 6443)).collect();
    let config = kubectl_json(context, &["config", "view", "--minify"]).await;
    let server = config.ok().and_then(|c| {
        restore::api_address(c["clusters"][0]["cluster"]["server"].as_str().unwrap_or(""))
    });
    if let Some(server) = server
        && !found.contains(&server)
    {
        found.push(server);
    }
    found
}

/// Refuses while a controller of the cluster is still there.
async fn gone(
    target: &Target,
    creds: &BTreeMap<String, Value>,
    api: &[(String, u16)],
) -> Result<()> {
    let mut servers = BTreeMap::new();
    for (provider, creds) in creds {
        let list = cloud::Provider::parse(provider)?
            .list_servers(creds)
            .await
            .with_context(|| {
                format!("listing {provider}'s servers, to see whether a controller is left")
            })?;
        servers.insert(provider.clone(), list);
    }
    let up = restore::still_up(target, &servers, api, restore::answers);
    if !up.is_empty() {
        bail!(
            "not restoring: the cluster still has a controller, and two would fight over its \
             addresses, volumes and servers.\n  {}\nOne controller left recovers by itself in \
             10 minutes. If it can't, power its server off and run this again",
            up.join("\n  ")
        );
    }
    Ok(())
}

fn confirm(context: &str, target: &Target) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!("not asking without a terminal: pass --yes to restore {context}");
    }
    if !target.others.is_empty() {
        println!(
            "\nThe other nodes joined through the controllers that are gone. Those not back in {} \
             minutes are replaced, and what runs on them moves.",
            RETURN_WITHIN.as_secs() / 60
        );
    }
    print!("\nRestore {context} ({})? [y/N] ", target.cluster_id);
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if !matches!(answer.trim(), "y" | "Y" | "yes") {
        bail!("nothing made");
    }
    Ok(())
}

/// The new controller.
struct Made {
    server: cloud::Server,
    ip: String,
    location: String,
    /// The key that gets in and the host key it shows, for as long as this
    /// runs.
    dir: tempfile::TempDir,
}

impl Made {
    /// Runs `script` as root there, by way of stdin so nothing of it is in
    /// a command line: its output.
    async fn ssh(&self, script: &str, input: &[u8]) -> Result<String> {
        // With input of its own the script is the command, and holds no
        // secret then.
        let (command, stdin) = if input.is_empty() {
            ("sh -s", script.as_bytes())
        } else {
            (script, input)
        };
        self.run(command, stdin).await
    }

    async fn run(&self, command: &str, stdin: &[u8]) -> Result<String> {
        use tokio::io::AsyncWriteExt;
        let known = self.dir.path().join("known_hosts");
        let mut child = tokio::process::Command::new("ssh")
            .args(["-F", "none", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR"])
            .args(["-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10"])
            .args([
                "-o",
                "ServerAliveInterval=15",
                "-o",
                "StrictHostKeyChecking=yes",
            ])
            .arg("-o")
            .arg(format!("UserKnownHostsFile={}", known.display()))
            .arg("-i")
            .arg(self.dir.path().join("login"))
            .arg(format!("root@{}", self.ip))
            .arg(command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("running ssh")?;
        let mut pipe = child.stdin.take().context("ssh has no stdin")?;
        // It may hang up before it read everything; its own words say why.
        let _ = pipe.write_all(stdin).await;
        drop(pipe);
        let out = child.wait_with_output().await?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !out.status.success() {
            bail!(
                "on {}: {}",
                self.ip,
                format!("{text}\n{}", String::from_utf8_lossy(&out.stderr).trim()).trim()
            );
        }
        Ok(text)
    }
}

/// Makes the server, in the first of `places` with room.
async fn make(
    target: &Target,
    creds: &BTreeMap<String, Value>,
    places: &[(String, String, String)],
) -> Result<Made> {
    let dir = tempfile::Builder::new()
        .prefix("uz-kube-restore-")
        .tempdir()?;
    let host = KeyPair::make(dir.path(), "host")?;
    let login = KeyPair::make(dir.path(), "login")?;
    let name = format!("{}-{}", target.group_name, join::random_text(6)?);
    let mut full = Vec::new();
    for (provider_name, location, server_type) in places {
        let provider = cloud::Provider::parse(provider_name)?;
        let creds = creds
            .get(provider_name)
            .with_context(|| format!("no credentials for {provider_name}"))?;
        let node = node(target, &name, provider_name, location);
        let spec = cloud::ServerSpec {
            provider: provider_name.clone(),
            name: name.clone(),
            server_type: server_type.clone(),
            image: target.group.image.clone(),
            location: Some(location.clone()),
            // The key the group's servers take. Without one, the
            // provider mails a password.
            ssh_public_key: Some(target.ssh_key.clone().unwrap_or(login.public.clone())),
            user_data: Some(restore::user_data(&host, &login)),
            labels: join::server_labels(&target.cluster_id, &node),
            ..cloud::ServerSpec::default()
        };
        let server = match provider.create_server(creds, &spec).await {
            Ok(server) => server,
            Err(e) if e.is_out_of_capacity() => {
                full.push(format!("{provider_name} {location}"));
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("making {name}")),
        };
        println!("made {name} at {provider_name} {location}");
        let mut made = Made {
            server,
            ip: String::new(),
            location: location.clone(),
            dir,
        };
        let id = made.server.id.clone();
        let address = async {
            let started = Instant::now();
            while made.server.public_ip4.is_none() {
                if started.elapsed() > Duration::from_secs(300) {
                    bail!("{name} has no address after 5 minutes");
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
                if let Some(s) = provider
                    .list_servers(creds)
                    .await?
                    .into_iter()
                    .find(|s| s.id == id)
                {
                    made.server = s;
                }
            }
            made.server.public_ip4.clone().context("no address")
        };
        let ready = match address.await {
            Ok(ip) => std::fs::write(
                made.dir.path().join("known_hosts"),
                format!("{ip} {}\n", host.public),
            )
            .map(|()| ip)
            .map_err(anyhow::Error::from),
            Err(e) => Err(e),
        };
        match ready {
            Ok(ip) => made.ip = ip,
            Err(e) => {
                provider.delete_server(creds, &id).await?;
                return Err(e);
            }
        }
        return Ok(made);
    }
    bail!("no room for a controller at {}", full.join(", "))
}

fn node<'a>(
    target: &'a Target,
    name: &str,
    provider: &'a str,
    location: &'a str,
) -> join::Node<'a> {
    join::Node {
        name: name.into(),
        group_name: &target.group_name,
        group: &target.group,
        provider,
        location,
    }
}

/// Turns the server into the cluster: until its API is up.
async fn bring_up(
    made: &Made,
    target: &Target,
    release: &Release,
    chosen: &Snapshot,
    bytes: &[u8],
) -> Result<()> {
    let started = Instant::now();
    while let Err(e) = made.ssh("true", b"").await {
        if started.elapsed() > Duration::from_secs(600) {
            return Err(e).context("no ssh to the new server after 10 minutes");
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    println!("resetting etcd from the snapshot on {}...", made.ip);
    let path = restore::snapshot_path(&chosen.name);
    made.ssh(&format!("umask 077; cat > {path}"), bytes).await?;
    let node = node(
        target,
        &made.server.name,
        &made.server.provider,
        &made.location,
    );
    let script = restore::script(target, &node, release, path)?;
    made.ssh(&script, b"").await.map(|_| ())
}

async fn delete(made: &Made, creds: &BTreeMap<String, Value>) -> Result<()> {
    let provider = cloud::Provider::parse(&made.server.provider)?;
    let creds = creds
        .get(&made.server.provider)
        .context("no credentials to delete it with")?;
    let started = Instant::now();
    // UpCloud stops a server before it goes.
    while let Err(e) = provider.delete_server(creds, &made.server.id).await {
        if started.elapsed() > Duration::from_secs(300) {
            return Err(e).with_context(|| format!("deleting {}", made.server.name));
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    Ok(())
}

/// The API's Floating IPs, to the new controller: the autoscaler would, in
/// a minute; kubectl works sooner this way.
async fn move_api(made: &Made, target: &Target, creds: &BTreeMap<String, Value>) -> Result<()> {
    let wanted = target.api_ips();
    let provider = cloud::Provider::parse(&made.server.provider)?;
    let creds = creds
        .get(&made.server.provider)
        .context("no credentials to move the API's address with")?;
    for ip in provider.list_floating_ips(creds).await? {
        if wanted.contains(&ip.ip) && cloud::Provider::reaches(&ip, &made.server) {
            provider
                .assign_floating_ip(creds, &ip.id, &made.server.id)
                .await
                .with_context(|| format!("moving {} to {}", ip.ip, made.server.name))?;
            println!("{} is on {} now", ip.ip, made.server.name);
        }
    }
    // Until it's routed there.
    let started = Instant::now();
    while !wanted.iter().all(|ip| restore::answers(ip, 6443)) {
        if started.elapsed() > Duration::from_secs(60) {
            println!("{} doesn't answer from here yet", wanted.join(", "));
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Ok(())
}

/// Hands the nodes that can't come back to the autoscaler.
async fn hand_over(made: &Made) -> Result<()> {
    let started = Instant::now();
    loop {
        let nodes: Value = serde_json::from_str(
            &made
                .ssh(&format!("{KUBECTL} get nodes -o json"), b"")
                .await?,
        )?;
        let cut_off = restore::cut_off(&nodes);
        // The snapshot's nodes say Ready until the API misses them, in
        // under a minute.
        let settled = started.elapsed() > Duration::from_secs(60);
        if settled && cut_off.is_empty() {
            return Ok(());
        }
        if started.elapsed() < RETURN_WITHIN {
            tokio::time::sleep(Duration::from_secs(10)).await;
            continue;
        }
        made.ssh(
            &format!("{KUBECTL} delete node {} --wait=false", cut_off.join(" ")),
            b"",
        )
        .await?;
        println!(
            "{} can't come back by {}: the autoscaler replaces {}",
            cut_off.join(", "),
            if cut_off.len() == 1 {
                "itself"
            } else {
                "themselves"
            },
            if cut_off.len() == 1 { "it" } else { "them" },
        );
        return Ok(());
    }
}

/// Says how far the autoscaler is until every group is back.
async fn follow(context: &str, groups: &groups::Groups, started: Instant) -> Result<()> {
    let mut said = String::new();
    let mut failing: Option<Instant> = None;
    while started.elapsed() < ALL_WITHIN {
        match kubectl_json(context, &["get", "nodes"]).await {
            Ok(nodes) => {
                failing = None;
                let (text, done) = restore::progress(groups, &nodes);
                if text != said {
                    println!("{}: {text}", took(started));
                    said = text;
                }
                if done {
                    println!("{}: {context} is back", took(started));
                    return Ok(());
                }
            }
            Err(e) => {
                let since = *failing.get_or_insert_with(Instant::now);
                if since.elapsed() > Duration::from_secs(180) {
                    return Err(e).context(
                        "the API is up, but kubectl doesn't reach it from here, so how far the \
                         other nodes are can't be seen",
                    );
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    bail!(
        "the API is up, but not every group is back after {}: `uz kube group` says why",
        took(started)
    )
}
