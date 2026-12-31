// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-kube-kit`: `uz kube kit`, see [`uz::kube::kit`].

use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uz::kube::bucket::{self, Setup};
use uz::kube::cluster::current_context;
use uz::kube::kit::{
    self, ACCESS, CLUSTER, LOCKED, OUTSIDE, Part, READ_FIELD, Settings, WRITE_FIELD,
};
use uz::kube::remote::{kubectl, kubectl_stdin};
use uz::kube::snapshot::{Keys, age as old};
use uz::kube::vault;
use uz::pinentry;

/// The recovery kit: what brings the cluster back when it's gone (#156).
///
/// The cluster's own secrets (the k3s server token, the providers' tokens,
/// the bastion's keys) are written to a bucket outside it whenever one
/// changes. What the cluster never has (the keys that read its snapshots and
/// open the vault's backups) is beside it in
/// ~/.config/uzcode/kube/<context>/kit. All of it is encrypted, and opens
/// with your passphrase, or with the key file you keep offline.
#[derive(Parser)]
#[command(name = "uz kube kit", bin_name = "uz kube kit", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT", global = true)]
    context: Option<String>,

    #[command(subcommand)]
    command: Command,
}

const EXAMPLES: &str = "Examples:
  uz kube kit keys --offline /media/me/usb/core-kit.key
                                     the two keys that open it, once
  uz kube kit apply                  the bucket, and what the cluster writes with
  uz kube kit access --add cloudfleet=FILE
                                     your admin certificate, and that file
  uz kube kit pull                   the newest one, beside your config
  uz kube kit open                   what's in it, by name (asks for the passphrase)
  uz kube kit open --key FILE        the same, with the offline key
  uz kube kit open -f uz-autoscaler/provider-tokens:hetzner";

#[derive(Subcommand)]
enum Command {
    /// Make the two key pairs that open the kit. One private key is locked
    /// with a passphrase a window asks for, and kept beside the kit; the
    /// other is written to a file to keep offline. Neither is anywhere else.
    Keys {
        /// Where the second key goes: a USB disk you unplug after.
        #[arg(long, value_name = "FILE")]
        offline: PathBuf,
    },
    /// Make the bucket, deliver what the autoscaler writes the kit with, and
    /// write the part the cluster doesn't have.
    Apply,
    /// Write the part that lets you in with no login: the kubeconfig of the
    /// context, admin certificate and all, and any file you add. It takes
    /// the public keys only: no passphrase and no vault. Each run writes the
    /// part anew, so name every file again.
    Access {
        /// A file to keep in it, under a name: `cloudfleet=~/.kube/other`.
        #[arg(long, value_name = "NAME=FILE")]
        add: Vec<String>,
    },
    /// Bring the newest kit of the bucket beside the user's config, and say
    /// how old it is. With the vault gone too, the key that reads the bucket
    /// comes from the kit itself, opened as `open` does.
    Pull {
        /// The offline key's file, instead of the passphrase, should the kit
        /// have to be opened for it.
        #[arg(long, value_name = "FILE")]
        key: Option<PathBuf>,
    },
    /// Open the kit beside the user's config: what's in it, by name. It
    /// needs no cluster, no vault and no network.
    Open {
        /// The offline key's file, instead of the passphrase.
        #[arg(long, value_name = "FILE")]
        key: Option<PathBuf>,
        /// Print one value: `<name>:<key>`.
        #[arg(short, long, value_name = "NAME:KEY")]
        field: Option<String>,
    },
}

/// What the outside part calls the key that reads the kits' bucket.
const IN_KIT: &str = "recovery-kit-read";

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("what brings the cluster back when it's gone, outside it");
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(cli)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz kube kit: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let _ = rustls_graviola::default_provider().install_default();
    let context = cli.context.map_or_else(current_context, Ok)?;
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    let dir = kit::dir(Path::new(&home), &context);
    match cli.command {
        Command::Keys { offline } => keys(&context, &dir, &offline),
        Command::Apply => apply(&context, &dir).await,
        Command::Access { add } => {
            let settings = need_settings(&dir)?;
            access(&context, &dir, &settings, &add).await
        }
        Command::Pull { key } => pull(&context, &dir, key.as_deref()).await,
        Command::Open { key, field } => open(&dir, key.as_deref(), field.as_deref()),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// Writes a file that wasn't there, for this user only, and waits for the
/// disk to have it.
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn keys(context: &str, dir: &Path, offline: &Path) -> Result<()> {
    let locked = dir.join(LOCKED);
    if locked.exists() || kit::read_settings(dir)?.is_some() {
        bail!(
            "{} has its keys already; new ones wouldn't open the kits made for them",
            dir.display()
        );
    }
    let passphrase = loop {
        let given = pinentry::ask(
            "uz: the recovery kit",
            &format!(
                "A new passphrase for the recovery kit of {context}, 16 characters or more.\n\
                 Write it down somewhere that isn't {context}: the password vault runs there."
            ),
            true,
        )?;
        if given.expose_secret().chars().count() >= 16 {
            break given;
        }
        eprintln!("too short: whoever finds the file can try as many as they like; asking again");
    };
    let (first, first_public) = vault::generate();
    let (second, second_public) = vault::generate();
    let sealed = vault::locked(&first, passphrase.clone())?;
    // It opens again, before anything is encrypted to it.
    if kit::unlock(&sealed, passphrase)?.expose_secret() != first.expose_secret() {
        bail!("the locked key didn't open again");
    }
    std::fs::create_dir_all(dir)?;
    let text = format!(
        "# The offline key of {context}'s recovery kit. It opens the kit with no passphrase:\n\
         #   uz kube kit open --key THIS_FILE\n\
         # or, without uz, `age -d -i THIS_FILE cluster.age` (an age with post-quantum keys).\n\
         # The kit is in evgnomon/config, kube/{context}/kit.\n{}\n",
        second.expose_secret()
    );
    write_new(offline, text.as_bytes())?;
    write_new(&locked, &sealed)?;
    write_settings(
        dir,
        &Settings {
            bucket: kit::default_bucket(context),
            recipients: vec![first_public, second_public],
        },
    )?;
    println!("{}: opens with the passphrase", locked.display());
    println!("{}: opens the kit by itself", offline.display());
    Ok(())
}

fn write_settings(dir: &Path, settings: &Settings) -> Result<()> {
    let text = format!(
        "# The recovery kit (uzcode/uzcode#156): the bucket the cluster writes it to, and\n\
         # the public keys it's encrypted to. `uz kube kit open` opens the .age files here.\n{}",
        serde_yaml::to_string(settings)?
    );
    std::fs::write(dir.join(kit::SETTINGS), text)?;
    Ok(())
}

fn store() -> Result<uz::secret::Store> {
    uz::secret::Store::open("")
}

fn kept(all: &Value, field: &str, context: &str) -> Option<Keys> {
    uz::secret::field(all, &format!("{field}.{context}")).and_then(Keys::from_vault)
}

fn need_settings(dir: &Path) -> Result<Settings> {
    kit::read_settings(dir)?
        .with_context(|| format!("{} isn't there: `uz kube kit keys` first", dir.display()))
}

async fn apply(context: &str, dir: &Path) -> Result<()> {
    // Before it takes a key that's kept elsewhere for one to make.
    uz::secret::shared::may_keep("", READ_FIELD)?;
    let mut settings = need_settings(dir)?;
    let all = store()?.get()?;
    let creds = uz::vm::cloud_credentials(&settings.bucket.provider)?;
    let service = bucket::service(&creds, &settings.bucket).await?;
    let endpoint = service.endpoint.clone().unwrap_or_default();
    if settings.bucket.endpoint != endpoint {
        settings.bucket.endpoint = endpoint;
        write_settings(dir, &settings)?;
    }
    let at = &settings.bucket;
    let setup = Setup::open(&creds, &service.uuid, at, "recovery-kit").await?;
    let known = kept(&all, WRITE_FIELD, context);
    let (user, keys) = setup.writer([known.clone()]).await?;
    if known.as_ref() != Some(&keys) {
        store()?.set_because(
            &format!("{WRITE_FIELD}.{context}"),
            keys.to_vault(),
            Some("the key the cluster writes its recovery kit with"),
        )?;
    }
    let field = format!("{READ_FIELD}.{context}");
    let read = setup
        .reader([kept(&all, READ_FIELD, context)], &field, |k| {
            store()?
                .set_because(
                    &field,
                    k.to_vault(),
                    Some("the key that reads the recovery kits: uz kube kit pull"),
                )
                .map(|_| ())
        })
        .await?;
    setup.keep_versions(&read).await?;
    bucket::until_ok("the cluster's key", || bucket::objects(at, &keys)).await?;
    setup.only(&user, &keys).await?;
    bucket::write_only(at, &keys, "the cluster's").await?;
    kubectl_stdin(
        context,
        &[
            "apply",
            "--server-side",
            "--force-conflicts",
            "--field-manager=uz",
            "-f",
            "-",
        ],
        &kit::secret(&settings, &keys).to_string(),
    )
    .await?;
    println!(
        "{}/{}: the autoscaler writes the kit to {} with it",
        uz::kube::groups::NAMESPACE,
        kit::SECRET,
        at.bucket
    );
    outside(context, dir, &settings, &all).await
}

/// Writes the part the cluster doesn't have.
async fn outside(context: &str, dir: &Path, settings: &Settings, all: &Value) -> Result<()> {
    let mut part = Part {
        context: context.to_string(),
        made: now(),
        ..Default::default()
    };
    let mut missing = Vec::new();
    // The dotted path in the default store, and its name in the kit.
    for (path, name) in [
        (
            format!("etcd_snapshots_read.{context}"),
            "etcd-snapshots-read",
        ),
        (format!("{READ_FIELD}.{context}"), IN_KIT),
        (format!("vault_backup_read.{context}"), "vault-backup-read"),
        (format!("vault_backup_key.{context}"), "vault-backup-key"),
        ("cloudflare2".to_string(), "cloudflare"),
        ("upcloud".to_string(), "upcloud"),
        ("hetzner".to_string(), "hetzner"),
    ] {
        match uz::secret::field(all, &path) {
            Some(Value::Object(map)) => {
                let values = map
                    .iter()
                    .map(|(k, v)| (k.clone(), uz::secret::raw(v)))
                    .collect();
                part.values.insert(name.into(), values);
            }
            Some(Value::String(value)) => {
                let one = BTreeMap::from([("value".to_string(), value.clone())]);
                part.values.insert(name.into(), one);
            }
            _ => missing.push(path),
        }
    }
    if !missing.is_empty() {
        bail!("the default store has no {}", missing.join(", "));
    }
    let names: Vec<&str> = part.values.keys().map(String::as_str).collect();
    let path = dir.join(OUTSIDE);
    std::fs::write(&path, kit::seal(&part, &settings.recipients)?)?;
    println!("{}: {}", path.display(), names.join(", "));
    // The way in is written once, and stays when the kubeconfig has no
    // certificate any more.
    if dir.join(ACCESS).exists() {
        return Ok(());
    }
    access(context, dir, settings, &[]).await
}

/// Writes the part that lets someone in with no login.
async fn access(context: &str, dir: &Path, settings: &Settings, add: &[String]) -> Result<()> {
    let config = kubectl(
        context,
        &["config", "view", "--minify", "--flatten", "--raw"],
    )
    .await?;
    let mut files = Vec::new();
    for given in add {
        let (name, file) = given
            .split_once('=')
            .with_context(|| format!("{given:?} isn't <name>=<file>"))?;
        let text = std::fs::read_to_string(file).with_context(|| format!("reading {file}"))?;
        files.push((name.to_string(), text));
    }
    let part = kit::access(context, now(), &config, files)?;
    let names: Vec<&str> = part.values.keys().map(String::as_str).collect();
    let path = dir.join(ACCESS);
    std::fs::write(&path, kit::seal(&part, &settings.recipients)?)?;
    println!("{}: {}", path.display(), names.join(", "));
    Ok(())
}

async fn pull(context: &str, dir: &Path, key: Option<&Path>) -> Result<()> {
    let settings = need_settings(dir)?;
    let in_store = store().and_then(|s| s.get());
    let read = match in_store.map(|all| kept(&all, READ_FIELD, context)) {
        Ok(Some(read)) => read,
        other => {
            if let Err(e) = other {
                eprintln!("uz kube kit: the bucket's key is taken from the kit: {e:#}");
            }
            let part = open_part(dir, OUTSIDE, &private_key(dir, key)?)?;
            part.values
                .get(IN_KIT)
                .and_then(|v| Keys::from_vault(&serde_json::json!(v)))
                .context("no read key for the kits' bucket: `uz kube kit apply` makes one")?
        }
    };
    let started = Instant::now();
    let (key, made) = loop {
        let found = kit::newest(&bucket::objects(&settings.bucket, &read).await?);
        match found {
            Some(found) => break found,
            None if started.elapsed() < Duration::from_secs(120) => {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            None => bail!(
                "no kit in {} yet: kubectl -n {} logs ds/uz-autoscaler",
                settings.bucket.bucket,
                uz::kube::groups::NAMESPACE
            ),
        }
    };
    let mut sealed = Vec::new();
    bucket::store(&settings.bucket, &read)?
        .get(&settings.bucket.bucket, &key, &mut sealed)
        .await?;
    let path = dir.join(CLUSTER);
    std::fs::write(&path, sealed)?;
    println!(
        "{}: {key}, {} old",
        path.display(),
        old(now().saturating_sub(made))
    );
    Ok(())
}

/// The private key in an age key file: its one line that isn't a comment.
fn key_in(file: &Path) -> Result<SecretString> {
    let text =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    text.lines()
        .map(str::trim)
        .find(|l| l.starts_with("AGE-SECRET-KEY"))
        .map(|l| SecretString::from(l.to_string()))
        .with_context(|| format!("{} has no key in it", file.display()))
}

/// The key that opens the kit: the offline one in `key`, else the one the
/// passphrase unlocks.
fn private_key(dir: &Path, key: Option<&Path>) -> Result<SecretString> {
    match key {
        Some(file) => key_in(file),
        None => {
            let locked = std::fs::read(dir.join(LOCKED))
                .with_context(|| format!("reading {}", dir.join(LOCKED).display()))?;
            let given = pinentry::ask(
                "uz: the recovery kit",
                &format!("The passphrase of the recovery kit in\n{}", dir.display()),
                false,
            )?;
            kit::unlock(&locked, given)
        }
    }
}

fn open_part(dir: &Path, file: &str, key: &SecretString) -> Result<Part> {
    let path = dir.join(file);
    let sealed = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    kit::open(&sealed, key).with_context(|| path.display().to_string())
}

fn open(dir: &Path, key: Option<&Path>, field: Option<&str>) -> Result<()> {
    let key = private_key(dir, key)?;
    let mut values = BTreeMap::new();
    for file in [CLUSTER, OUTSIDE, ACCESS] {
        // A kit from before it had this part.
        if file == ACCESS && !dir.join(file).exists() {
            continue;
        }
        let part = open_part(dir, file, &key)?;
        if field.is_none() {
            println!(
                "{file}: {}, made {} ago",
                part.context,
                old(now().saturating_sub(part.made))
            );
            for (name, keys) in &part.values {
                let keys: Vec<&str> = keys.keys().map(String::as_str).collect();
                println!("  {name}  ({})", keys.join(", "));
            }
        }
        values.extend(part.values);
    }
    if let Some(field) = field {
        let (name, key) = field
            .rsplit_once(':')
            .context("a value is named <name>:<key>")?;
        let value = values
            .get(name)
            .and_then(|keys| keys.get(key))
            .with_context(|| format!("the kit has no {field}"))?;
        println!("{value}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_command_line_is_sound() {
        Cli::command().debug_assert();
    }

    #[test]
    fn the_offline_file_is_read_past_its_comments() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("k");
        write_new(&file, b"# a comment\nAGE-SECRET-KEY-PQ-1X\n").unwrap();
        assert_eq!(
            key_in(&file).unwrap().expose_secret(),
            "AGE-SECRET-KEY-PQ-1X"
        );
        // One that's there is never written over.
        assert!(write_new(&file, b"x").is_err());
    }
}
