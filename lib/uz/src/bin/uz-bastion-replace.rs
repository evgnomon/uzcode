// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-bastion-replace`: `uz bastion replace`, see [`uz::kube::bastion`].

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use cloud::{FloatingIp, Labels, Provider, ProviderError, Server, ServerSpec};
use serde_json::{Value, json};
use std::future::Future;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::{Duration, Instant};
use uz::kube::bastion::{self, Hands};
use uz::kube::cluster::current_context;
use uz::kube::groups::{self, Group, Purpose, Role};
use uz::kube::join::{self, Release};
use uz::wg;

/// This machine's WireGuard key, where uzcoded keeps it.
const PRIVATE_KEY: &str = "/etc/uz/wireguard/private.key";
/// How long a new bastion gets to come up. The autoscaler, if there is one,
/// gives up on a server of its group after ten minutes, so the address is on
/// it before that.
const COMES_UP: Duration = Duration::from_secs(8 * 60);
/// How long it gets to answer on the Floating IP: your tunnel notices within
/// half a minute that the other end is another server.
const ANSWERS: Duration = Duration::from_secs(3 * 60);
/// How long a provider gets to power a server on or off, or delete it.
const POWER: Duration = Duration::from_secs(5 * 60);

/// A new bastion on the same address, made from here without the cluster.
///
/// The autoscaler replaces the bastion by itself; this is for the day the
/// cluster is what's broken. It makes a server with the bastion's keys and
/// settings from the vault, waits until it answers with them, and moves the
/// Floating IP to it, so your machines reconnect by themselves. The old
/// server is powered off and kept. If the new one doesn't answer on the
/// address, the address goes back to the old one.
#[derive(Parser)]
#[command(name = "uz bastion replace", bin_name = "uz bastion replace", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The cluster's name, as its groups are kept under
    /// ~/.config/uzcode/kube/NAME [default: kubectl's current context].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT", global = true)]
    context: Option<String>,

    /// The bastion's group, when there are more than one.
    #[arg(long, value_name = "NAME", global = true)]
    group: Option<String>,

    /// Read the bastion's keys and settings from this file (`-` for stdin)
    /// instead of the vault, as `uz bastion bundle` prints them: the recovery
    /// kit has them when the vault went down with the cluster. Also
    /// UZ_BASTION_BUNDLE, or `bastion_bundle:` under `uz:`.
    #[arg(long, value_name = "FILE", global = true)]
    bastion_bundle: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Look, and touch nothing: is everything there to replace the bastion?
    Check,
    /// Go back to the old server: start it, give it the address, and delete
    /// the new one once the old one answers.
    Back,
    /// Remove the old server for good. It has to have been off for a day,
    /// and the new one has to answer.
    RemoveOld,
}

const EXAMPLES: &str = "Examples:
  uz bastion replace check          what it would do, and whether it could
  uz bastion replace                a new bastion, on the same address
  uz bastion replace back           no, the old one after all
  uz bastion replace remove-old     a day later: the old server goes

With the cluster gone, and the vault that runs on it:
  uz kube kit open -f uz-autoscaler/bastion-keys:bastion.toml |
    uz bastion replace --context core --bastion-bundle -";

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(cli)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz bastion replace: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let _ = rustls_graviola::default_provider().install_default();
    let context = match cli.context {
        Some(context) => context,
        None => current_context().context("name the cluster with --context")?,
    };
    let bundle = uz::flag::value(cli.bastion_bundle, "--bastion-bundle");
    let mut hands = Live::new(&context, cli.group, bundle).await?;
    let group = hands.group_name.clone();
    match cli.command {
        Some(Command::Check) => check(&mut hands).await,
        None => {
            let started = Instant::now();
            let done = bastion::replace(&mut hands, &group).await?;
            println!(
                "{} is the bastion now, on {} ({}m{:02}s)",
                done.new.name,
                hands.ip.ip,
                started.elapsed().as_secs() / 60,
                started.elapsed().as_secs() % 60
            );
            if let Some((old, at)) = done.old {
                println!(
                    "{} ({}) has been off since {} and is kept: `uz bastion replace back` goes \
                     back to it, `uz bastion replace remove-old` removes it, from {} on",
                    old.name,
                    old.id,
                    time(at),
                    time(at + bastion::KEEP_SECS)
                );
            }
            println!(
                "it isn't in the console: with the cluster well, `uz daemon register {group}` \
                 puts it there"
            );
            Ok(())
        }
        Some(Command::Back) => {
            let old = bastion::back(&mut hands, &group).await?;
            println!("{} is the bastion again, on {}", old.name, hands.ip.ip);
            Ok(())
        }
        Some(Command::RemoveOld) => {
            let old = bastion::remove_old(&mut hands, &group).await?;
            println!("{} ({}) is deleted", old.name, old.id);
            Ok(())
        }
    }
}

fn time(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0)
        .unwrap_or_default()
        .format("%Y-%m-%d %H:%M UTC")
        .to_string()
}

async fn check(hands: &mut Live) -> Result<()> {
    let bastions = bastion::look(hands, &hands.group_name.clone()).await?;
    println!(
        "a new one: {} {} in {}, {}, uzcoded {}",
        hands.provider.name(),
        hands.server_type,
        hands.location,
        hands.group.image,
        hands.release.tag
    );
    match &bastions.holder {
        Some(h) => {
            println!("{} is on {} ({}, {})", hands.ip.ip, h.name, h.id, h.status);
            match hands.ask(&h.name).await {
                Ok(()) => println!("it answers through this machine's tunnel, with the same keys"),
                Err(e) => println!("it doesn't answer: {e:#}"),
            }
        }
        None => println!("{} is on no server", hands.ip.ip),
    }
    if let Some(kept) = &bastions.kept {
        println!(
            "{} ({}, {}) is kept{}",
            kept.name,
            kept.id,
            kept.status,
            match bastion::too_soon(kept, hands.now()) {
                Some(why) => format!(": {why}"),
                None => ", and may go".into(),
            }
        );
    }
    match bastion::in_the_way(&bastions) {
        Some(why) => bail!("{why}"),
        None => println!("nothing is in the way"),
    }
    Ok(())
}

/// The provider, and this machine's tunnel and ssh.
struct Live {
    provider: Provider,
    credentials: Value,
    group_name: String,
    group: Group,
    ip: FloatingIp,
    server_type: String,
    location: String,
    release: Release,
    ssh_public_key: String,
    /// What the new bastion comes up with, private keys and all.
    bundle: String,
    /// Its WireGuard public key and port, and its address in the tunnel.
    public_key: String,
    port: u16,
    address: String,
    /// This machine's WireGuard private key.
    ours: String,
    /// The bastion's SSH host keys, the only ones ssh takes.
    known_hosts: tempfile::NamedTempFile,
}

impl Live {
    async fn new(context: &str, named: Option<String>, bundle: Option<String>) -> Result<Live> {
        let home = PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?);
        let path = groups::groups_path(&home, context);
        let all = groups::read_groups(&path)?;
        let mut bastions = all.into_iter().filter(|(name, g)| {
            g.role == Role::Bastion && named.as_ref().is_none_or(|n| n == name)
        });
        let (group_name, group) = match (bastions.next(), bastions.next()) {
            (Some(one), None) => one,
            (None, _) => bail!("no bastion group in {}", path.display()),
            _ => bail!("{} has more than one: name it with --group", path.display()),
        };
        let listed = group
            .floating_ips
            .iter()
            .find(|ip| ip.purpose == Purpose::Bastion && !ip.ip.is_empty())
            .with_context(|| format!("{group_name} has no bastion Floating IP"))?;
        let (provider_name, _) = group
            .ip_home(listed)
            .with_context(|| format!("no provider has {}", listed.ip))?;
        let provider = Provider::parse(&provider_name)?;
        let credentials = uz::vm::cloud_credentials(&provider_name)?;
        let ip = provider
            .list_floating_ips(&credentials)
            .await?
            .into_iter()
            .find(|f| f.ip == listed.ip)
            .with_context(|| format!("{} isn't one of {provider_name}'s", listed.ip))?;
        let offer = group
            .providers
            .iter()
            .find(|o| o.name == provider_name)
            .with_context(|| format!("{group_name} has no server type at {provider_name}"))?;
        let location = offer
            .locations
            .iter()
            .find(|l| provider.network_zone(l) == ip.network_zone)
            .with_context(|| format!("{} reaches none of {group_name}'s locations", ip.ip))?
            .clone();

        let bundle = read_bundle(context, &group_name, bundle.as_deref())?;
        let settings: toml::Table = toml::from_str(&bundle).context("the bastion's keys")?;
        let keys = Keys::of(&settings)?;
        let ours = private_key()?;
        let us = wg::public_key(&ours).with_context(|| PRIVATE_KEY.to_string())?;
        if !keys.peers.contains(&us) {
            bail!(
                "this machine ({us}) isn't one of the bastion's peers in these settings: it \
                 couldn't tell whether a new one answers, and wouldn't reach it"
            );
        }
        let mut known_hosts = tempfile::NamedTempFile::new()?;
        for key in &keys.host_keys {
            writeln!(known_hosts, "{} {key}", keys.address)?;
        }
        known_hosts.flush()?;

        let ssh_public_key = std::fs::read_to_string(home.join(".ssh/id_ed25519.pub"))
            .context("the SSH key the new bastion lets in: ~/.ssh/id_ed25519.pub")?
            .trim()
            .to_string();
        let release = release(&path).await?;
        Ok(Live {
            provider,
            credentials,
            server_type: offer.server_type.clone(),
            location,
            group_name,
            ip,
            release,
            ssh_public_key,
            bundle,
            public_key: keys.public_key,
            port: keys.port,
            address: keys.address,
            ours,
            known_hosts,
            group,
        })
    }

    /// Ask once, through this machine's tunnel, whether `name` is the
    /// bastion there: with the SSH host keys it should have.
    async fn ask(&self, name: &str) -> Result<()> {
        let mut ssh = tokio::process::Command::new("ssh");
        // Only what's said here: no alias of yours, no host key met before.
        ssh.args(["-F", "none", "-o", "BatchMode=yes"])
            .args(["-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=5"])
            .args(["-o", "StrictHostKeyChecking=yes"])
            .args(["-o", "GlobalKnownHostsFile=/dev/null", "-o"])
            .arg(format!(
                "UserKnownHostsFile={}",
                self.known_hosts.path().display()
            ))
            .arg(format!("root@{}", self.address))
            .arg("hostname")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let out = tokio::time::timeout(Duration::from_secs(30), ssh.output())
            .await
            .context("ssh hangs")?
            .context("running ssh")?;
        let said = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !out.status.success() {
            let why = String::from_utf8_lossy(&out.stderr);
            bail!("ssh to {}: {}", self.address, why.trim());
        }
        if said != name {
            bail!("{} is {said}, not {name}", self.address);
        }
        Ok(())
    }

    async fn server(&self, id: &str) -> Result<Option<Server>> {
        Ok(self
            .provider
            .list_servers(&self.credentials)
            .await?
            .into_iter()
            .find(|s| s.id == id))
    }
}

/// `what` again every `pause` until it goes well, or its last error once
/// `patience` is over.
async fn until<T, F: Future<Output = Result<T>>>(
    patience: Duration,
    pause: Duration,
    mut what: impl FnMut() -> F,
) -> Result<T> {
    let started = Instant::now();
    loop {
        match what().await {
            Ok(done) => return Ok(done),
            Err(e) if started.elapsed() >= patience => {
                return Err(e.context(format!("after {}s", started.elapsed().as_secs())));
            }
            Err(_) => tokio::time::sleep(pause).await,
        }
    }
}

const PAUSE: Duration = Duration::from_secs(5);

impl Hands for Live {
    fn say(&mut self, what: &str) {
        println!("{} {what}", chrono::Utc::now().format("%H:%M:%S"));
    }

    async fn servers(&mut self) -> Result<Vec<Server>> {
        Ok(self.provider.list_servers(&self.credentials).await?)
    }

    async fn holder(&mut self) -> Result<Option<String>> {
        let ips = self.provider.list_floating_ips(&self.credentials).await?;
        let ip = ips
            .into_iter()
            .find(|f| f.id == self.ip.id)
            .with_context(|| format!("{} is gone", self.ip.ip))?;
        Ok(ip.server)
    }

    async fn label(&mut self, server: &Server, labels: &Labels) -> Result<()> {
        self.provider
            .set_labels(&self.credentials, &server.id, labels)
            .await?;
        Ok(())
    }

    async fn create(&mut self, name: &str, cluster: Option<&str>) -> Result<Server> {
        let provider = self.provider.name();
        let node = join::Node {
            name: name.to_string(),
            group_name: &self.group_name,
            group: &self.group,
            provider,
            location: &self.location,
        };
        let bundle = join::bastion_alone(&self.bundle, &node)?;
        let mut labels = join::server_labels(cluster.unwrap_or_default(), &node);
        labels.retain(|_, value| !value.is_empty());
        let spec = ServerSpec {
            provider: provider.to_string(),
            name: name.to_string(),
            server_type: self.server_type.clone(),
            image: self.group.image.clone(),
            location: Some(self.location.clone()),
            ssh_public_key: Some(self.ssh_public_key.clone()),
            user_data: Some(join::user_data(&bundle, &self.release)),
            labels,
            ..ServerSpec::default()
        };
        Ok(self
            .provider
            .create_server(&self.credentials, &spec)
            .await?)
    }

    async fn has_the_key(&mut self, server: &Server) -> Result<()> {
        let started = Instant::now();
        let this = &*self;
        let ip = until(COMES_UP, PAUSE, || async {
            this.server(&server.id)
                .await?
                .with_context(|| format!("{} is gone", server.name))?
                .public_ip4
                .context("it has no address yet")
        })
        .await?;
        let at = SocketAddr::new(ip.parse()?, this.port);
        until(COMES_UP.saturating_sub(started.elapsed()), PAUSE, || {
            wg::asks(&this.ours, &this.public_key, at, Duration::from_secs(3))
        })
        .await
    }

    async fn assign(&mut self, server: &Server) -> Result<()> {
        self.provider
            .assign_floating_ip(&self.credentials, &self.ip.id, &server.id)
            .await?;
        Ok(())
    }

    async fn answers(&mut self, server: &Server) -> Result<()> {
        until(ANSWERS, PAUSE, || self.ask(&server.name)).await
    }

    async fn power(&mut self, server: &Server, on: bool) -> Result<()> {
        let this = &*self;
        until(POWER, PAUSE, || async {
            match on {
                true => this.provider.power_on(&this.credentials, &server.id).await,
                false => this.provider.power_off(&this.credentials, &server.id).await,
            }?;
            let now = this
                .server(&server.id)
                .await?
                .with_context(|| format!("{} is gone", server.name))?;
            let there = match on {
                true => matches!(now.status.as_str(), "started" | "running"),
                false => bastion::is_off(&now),
            };
            if !there {
                bail!("{} is {}", now.name, now.status);
            }
            Ok(())
        })
        .await
    }

    async fn delete(&mut self, server: &Server) -> Result<()> {
        let started = Instant::now();
        loop {
            match self
                .provider
                .delete_server(&self.credentials, &server.id)
                .await
            {
                // UpCloud has it stopped first.
                Err(ProviderError::Api { status: 409, .. }) if started.elapsed() < POWER => {
                    tokio::time::sleep(PAUSE).await
                }
                done => return Ok(done?),
            }
        }
    }

    fn now(&self) -> i64 {
        chrono::Utc::now().timestamp()
    }
}

/// What the bastion's settings say about how it's reached.
struct Keys {
    public_key: String,
    port: u16,
    address: String,
    peers: Vec<String>,
    /// `<type> <base64>` of each.
    host_keys: Vec<String>,
}

impl Keys {
    fn of(bundle: &toml::Table) -> Result<Keys> {
        let text = |v: &toml::Value| v.as_str().unwrap_or_default().trim().to_string();
        let mesh = bundle.get("mesh").context("no mesh section")?;
        let private = mesh.get("private_key").map(text).unwrap_or_default();
        let public_key = wg::public_key(&private).context("its private key")?;
        if mesh.get("public_key").map(text).as_ref() != Some(&public_key) {
            bail!("the private key isn't the one of the public key your machines know");
        }
        let config = mesh.get("config").map(text).unwrap_or_default();
        let config: toml::Table = toml::from_str(&config).context("its mesh config")?;
        let wireguard = config.get("wireguard").context("no wireguard settings")?;
        let address = wireguard.get("address").map(text).unwrap_or_default();
        let address = address.split('/').next().unwrap_or_default().to_string();
        let port = wireguard
            .get("listen_port")
            .and_then(toml::Value::as_integer)
            .and_then(|p| u16::try_from(p).ok())
            .context("no listen_port")?;
        let peers = config
            .get("peer")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|p| p.get("public_key").map(text))
            .collect();
        let host_keys: Vec<String> = bundle
            .get("ssh")
            .and_then(|s| s.get("host_keys"))
            .and_then(toml::Value::as_table)
            .into_iter()
            .flatten()
            .filter(|(name, _)| name.ends_with(".pub"))
            .map(|(_, key)| {
                let key = text(key);
                let words: Vec<&str> = key.split_whitespace().take(2).collect();
                words.join(" ")
            })
            .collect();
        if address.is_empty() || host_keys.is_empty() {
            bail!("no tunnel address, or no SSH host keys");
        }
        Ok(Keys {
            public_key,
            port,
            address,
            peers,
            host_keys,
        })
    }
}

/// The bastion's keys and settings: from `file`, else what `uz bastion
/// bundle` (built by lib/daemon) takes from the vault.
fn read_bundle(context: &str, group: &str, file: Option<&str>) -> Result<String> {
    match file {
        Some("-") => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text)?;
            Ok(text)
        }
        Some(file) => std::fs::read_to_string(file).with_context(|| format!("reading {file}")),
        None => {
            let program = uz::dispatch::resolve("uz-bastion").context("uz-bastion isn't there")?;
            let out = std::process::Command::new(program)
                .args(["bundle", "--context", context, group])
                .stdin(Stdio::null())
                .stderr(Stdio::inherit())
                .output()
                .context("running uz-bastion")?;
            if !out.status.success() {
                bail!(
                    "the bastion's keys can't be had from the vault; --bastion-bundle takes them \
                     from elsewhere, like the recovery kit"
                );
            }
            String::from_utf8(out.stdout).context("the bastion's keys")
        }
    }
}

/// This machine's WireGuard key, which only root reads.
fn private_key() -> Result<String> {
    if let Ok(key) = std::fs::read_to_string(PRIVATE_KEY) {
        return Ok(key.trim().to_string());
    }
    let out = std::process::Command::new("sudo")
        .args(["-n", "cat", PRIVATE_KEY])
        .stdin(Stdio::null())
        .output()
        .context("running sudo")?;
    if !out.status.success() {
        bail!(
            "this machine's WireGuard key ({PRIVATE_KEY}) can't be read: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The uzcoded build the cluster's nodes run, as `uz daemon publish` kept it
/// beside the groups; else this uz's release.
async fn release(groups: &Path) -> Result<Release> {
    let path = groups.with_file_name("uzcoded.json");
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let data: Value = serde_json::from_str(&text)
                .with_context(|| format!("reading {}", path.display()))?;
            match Release::published(&json!({ "data": data }))? {
                Some(release) => Ok(release),
                None => Release::fetch(None).await,
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Release::fetch(None).await,
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUNDLE: &str = r#"
[mesh]
private_key = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
public_key = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
config = """
[wireguard]
interface = "wg-uzcode"
address = "10.10.0.1/24"
listen_port = 51820
[[peer]]
name = "laptop"
public_key = "one="
"""
[ssh.host_keys]
ssh_host_ed25519_key = "PRIVATE"
"ssh_host_ed25519_key.pub" = "ssh-ed25519 AAAA root@bastion\n"
"#;

    #[test]
    fn the_settings_say_how_the_bastion_is_reached() {
        let keys = Keys::of(&toml::from_str(BUNDLE).unwrap()).unwrap();
        assert_eq!((keys.address.as_str(), keys.port), ("10.10.0.1", 51820));
        assert_eq!(keys.peers, ["one="]);
        assert_eq!(keys.host_keys, ["ssh-ed25519 AAAA"]);

        // Keys your machines don't know are no use.
        let other = BUNDLE.replace("public_key = \"hSDw", "public_key = \"iSDw");
        assert!(Keys::of(&toml::from_str(&other).unwrap()).is_err());
    }

    #[test]
    fn the_command_line_is_sound() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
