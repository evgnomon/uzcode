// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-kube-vault`: `uz kube vault`, see [`uz::kube::vault`]. `agent` is
//! the `backup` container of the vault's pod.

use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{Context, Result, bail};
use axum::{Router, routing::get};
use clap::{Parser, Subcommand};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uz::kube::bucket::{self, Setup};
use uz::kube::cluster::current_context;
use uz::kube::remote::{kubectl, kubectl_stdin};
use uz::kube::roles::vaultwarden::{IMAGE, NAME, NAMESPACE, SNAPSHOT};
use uz::kube::snapshot::{self, Bucket, Keys, STALE_AFTER_SECS, age as old};
use uz::kube::vault::{
    self, Backup, FIELDS, KEY_FIELD, METRICS_PORT, NEWEST_METRIC, READ_FIELD, SECRET, SIZE_METRIC,
    WRITE_FIELD,
};
use uz::kube::vault_items as items;

/// Vaultwarden's backups in object storage outside the cluster (#262).
///
/// The vault's pod makes one every hour: the database, the attachments and
/// the key its logins are signed with, encrypted to a public key before
/// they leave the pod. They go to a bucket of the cluster's own
/// (~/.config/uzcode/kube/<context>/vault.yaml), which keeps a week of
/// them. The cluster can't open one, read the bucket or delete from it: the
/// private key (vault_backup_key.<context>) and the read key
/// (vault_backup_read.<context>) are in the default store of `uz secret`.
#[derive(Parser)]
#[command(name = "uz kube vault", bin_name = "uz kube vault", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT", global = true)]
    context: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

const EXAMPLES: &str = "Examples:
  uz kube vault apply          make the bucket and the keys, deliver what the cluster needs
  uz kube sync -t vaultwarden  run the vault, once vaultwarden_host is set
  uz kube vault                the backups in the bucket, the newest last
  uz kube vault now            make one now
  uz kube vault verify         start a throwaway vault here on the newest
  uz kube vault key FILE       the private key, locked with a passphrase, to keep elsewhere
  uz kube vault items          what the organizations have, by name, never a value
  uz kube vault take my-app/smtp --reason 'the mail account orders go out from'
                               hand a Secret over: an item in `core`, kept by vault-sync";

#[derive(Subcommand)]
enum Command {
    /// The backups in the bucket, oldest first, and how old the newest is.
    /// Read from the bucket itself, so it works without the cluster.
    List,
    /// Make what vault.yaml says (writing it first, beside etcd's snapshots,
    /// when it isn't there), through UpCloud's API (UPCLOUD_TOKEN or the
    /// vault, as `uz vm` finds it): the bucket, versioned, with a lifecycle
    /// that expires each backup after keep_days, and its users. The key pair
    /// is made once. The cluster gets the public key and an S3 key that puts
    /// and lists, shown not to get or delete; the rest stays in the default
    /// store.
    Apply,
    /// Make a backup now, and wait for it to be in the bucket.
    Now,
    /// Restore a backup here, in throwaway podman containers: it is opened
    /// with the private key, SQLite checks every page of the database, and
    /// Vaultwarden starts on it with no network but this machine's own.
    /// Nothing is left behind.
    Verify {
        /// The backup [default: the newest].
        #[arg(long)]
        backup: Option<String>,
    },
    /// Write the private key that opens the backups to FILE, locked with a
    /// passphrase it asks for: `age -d FILE` opens it. For a USB stick: with
    /// this machine gone and no copy of the key, the backups open for no one.
    Key { file: PathBuf },
    /// Accept an invitation to an organization, for uz's own account or
    /// vault-sync's: the link it was mailed as is read from stdin. The
    /// account is made with a password nobody sees; uz's is kept in this
    /// desktop's keyring, vault-sync's in the cluster. Then whoever invited
    /// it confirms it.
    Join {
        /// The account is vault-sync's.
        #[arg(long)]
        sync: bool,
    },
    /// Invite an address to an organization, as a plain user.
    Invite { organization: String, email: String },
    /// Confirm a member who accepted: only then can they read anything.
    Confirm { organization: String, email: String },
    /// Take uz's own account out of an organization: out of `core`, once its
    /// Secrets are handed over. Its owner can invite it again.
    Leave { organization: String },
    /// The items of the organizations uz's account is in, with the names of
    /// their fields. Never a value.
    Items,
    /// Change one field of an item uz made: the new value is the first line
    /// of stdin. For `core`, vault-sync takes it from there.
    Set {
        organization: String,
        #[arg(value_name = "COLLECTION/ITEM")]
        item: String,
        field: String,
    },
    /// Hand Secrets over to vault-sync: each becomes an item in the vault's
    /// `core`, is read back and compared, and is changed there from then on.
    /// The Secret itself stays as it is, so nothing restarts.
    Take {
        #[arg(required = true, value_name = "NAMESPACE/SECRET")]
        secrets: Vec<String>,
        /// Why the cluster has them, for the items' notes.
        #[arg(long)]
        reason: String,
    },
    /// The `backup` container of the vault's pod.
    #[command(hide = true)]
    Agent { data: PathBuf },
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("the password vault's backups in object storage outside the cluster");
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(cli)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz kube vault: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let _ = rustls_graviola::default_provider().install_default();
    let command = cli.command.unwrap_or(Command::List);
    if let Command::Agent { data } = command {
        return agent(&data).await;
    }
    let context = cli.context.map_or_else(current_context, Ok)?;
    match command {
        Command::List => list(&context).await,
        Command::Apply => apply(&context).await,
        Command::Now => now(&context).await,
        Command::Verify { backup } => verify(&context, backup.as_deref()).await,
        Command::Key { file } => key(&context, &file),
        Command::Join { sync } => items::join(&context, sync).await,
        Command::Invite {
            organization,
            email,
        } => items::invite(&context, &organization, &email).await,
        Command::Confirm {
            organization,
            email,
        } => items::confirm(&context, &organization, &email).await,
        Command::Leave { organization } => items::leave(&context, &organization).await,
        Command::Items => items::list(&context).await,
        Command::Set {
            organization,
            item,
            field,
        } => items::set(&context, &organization, &item, &field).await,
        Command::Take { secrets, reason } => items::take(&context, &secrets, &reason).await,
        Command::Agent { .. } => unreachable!("handled above"),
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

/// The bucket of `context` as vault.yaml says.
fn bucket_of(context: &str) -> Result<Bucket> {
    let path = vault::path(&home()?, context);
    snapshot::read(&path)?.with_context(|| {
        format!(
            "{} isn't there: `uz kube vault apply` sets the bucket up",
            path.display()
        )
    })
}

/// The default store, where the keys are kept.
fn store() -> Result<uz::secret::Store> {
    uz::secret::Store::open("")
}

/// What the default store has under `<field>.<context>`.
fn kept(field: &str, context: &str) -> Result<Option<Value>> {
    let store = store()?;
    if !store.exists() {
        return Ok(None);
    }
    let all = store.get()?;
    Ok(uz::secret::field(&all, &format!("{field}.{context}")).cloned())
}

fn kept_keys(field: &str, context: &str) -> Result<Option<Keys>> {
    Ok(kept(field, context)?.as_ref().and_then(Keys::from_vault))
}

/// The private key that opens the backups, `None` when there's none yet.
fn private_key(context: &str) -> Result<Option<SecretString>> {
    Ok(kept(KEY_FIELD, context)?
        .as_ref()
        .and_then(Value::as_str)
        .filter(|k| !k.is_empty())
        .map(|k| SecretString::from(k.to_string())))
}

fn need_private_key(context: &str) -> Result<SecretString> {
    private_key(context)?.with_context(|| {
        format!(
            "the default store has no {KEY_FIELD}.{context}, which opens the backups; put it \
             back from the copy `uz kube vault key` made"
        )
    })
}

fn read_keys(context: &str) -> Result<Keys> {
    kept_keys(READ_FIELD, context)?.with_context(|| {
        format!(
            "the default store has no {READ_FIELD}.{context}, the key that reads the bucket: \
             `uz kube vault apply` makes one"
        )
    })
}

async fn backups(bucket: &Bucket, keys: &Keys) -> Result<Vec<Backup>> {
    Ok(vault::backups(&bucket::objects(bucket, keys).await?))
}

async fn list(context: &str) -> Result<()> {
    let bucket = bucket_of(context)?;
    let found = backups(&bucket, &read_keys(context)?).await?;
    let Some(newest) = found.last() else {
        println!("no backups in {} yet", bucket.bucket);
        return Ok(());
    };
    let now = now_secs();
    for b in &found {
        println!(
            "{}  {:>9}  {}",
            b.key,
            uz::fs::human(b.size),
            old(now.saturating_sub(b.taken))
        );
    }
    let age = now.saturating_sub(newest.taken);
    println!(
        "\n{} backups in {}/{}; the newest is {} old{}",
        found.len(),
        bucket.endpoint,
        bucket.bucket,
        old(age),
        if age > STALE_AFTER_SECS {
            ": too old, the hourly ones aren't landing"
        } else {
            ""
        }
    );
    Ok(())
}

async fn apply(context: &str) -> Result<()> {
    // Before it takes a key that's kept elsewhere for one to make.
    uz::secret::shared::may_keep("", KEY_FIELD)?;
    let path = vault::path(&home()?, context);
    let mut bucket = match snapshot::read(&path)? {
        Some(b) => b,
        None => {
            let b = vault::default_bucket(context);
            vault::write(&path, &b)?;
            println!("wrote {}: bucket {}", path.display(), b.bucket);
            b
        }
    };

    // The key pair, made once. The private key goes in the store before
    // anything is encrypted to it.
    let private = match private_key(context)? {
        Some(k) => k,
        None => {
            let (key, _) = vault::generate();
            let field = format!("{KEY_FIELD}.{context}");
            store()?
                .set(&field, Value::String(key.expose_secret().to_string()))
                .context("the private key couldn't go in the default store")?;
            println!("made the key that opens the backups: {field} in the default store");
            key
        }
    };
    let recipient = vault::public(private.expose_secret())?;

    let creds = uz::vm::cloud_credentials(&bucket.provider)?;
    let service = bucket::service(&creds, &bucket).await?;
    let endpoint = service.endpoint.clone().unwrap_or_default();
    if bucket.endpoint != endpoint {
        bucket.endpoint = endpoint;
        vault::write(&path, &bucket)?;
    }
    let setup = Setup::open(&creds, &service.uuid, &bucket, "vault-backups").await?;
    let in_store = kept_keys(WRITE_FIELD, context)?;
    let (user, keys) = setup
        .writer([in_store.clone(), cluster_keys(context).await?])
        .await?;
    if in_store.as_ref() != Some(&keys) {
        store()?.set(&format!("{WRITE_FIELD}.{context}"), keys.to_vault())?;
    }
    let field = format!("{READ_FIELD}.{context}");
    let read = setup
        .reader([kept_keys(READ_FIELD, context)?], &field, |k| {
            store()?.set(&field, k.to_vault()).map(|_| ())
        })
        .await?;
    setup.keep_versions(&read).await?;
    bucket::until_ok("the cluster's key", || bucket::objects(&bucket, &keys)).await?;
    setup.only(&user, &keys).await?;
    bucket::write_only(&bucket, &keys, "the cluster's").await?;

    // Delivered to the vault's namespace, which the role labels later.
    let namespace = kubectl(
        context,
        &[
            "get",
            "namespace",
            NAMESPACE,
            "--ignore-not-found",
            "-o",
            "name",
        ],
    )
    .await?;
    if namespace.trim().is_empty() {
        kubectl(context, &["create", "namespace", NAMESPACE]).await?;
    }
    let manifest = vault::secret(NAMESPACE, &bucket, &keys, &recipient);
    // Server-side: a plain apply would keep the key in an annotation too.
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
        &manifest.to_string(),
    )
    .await?;
    println!(
        "{NAMESPACE}/{SECRET}: {}/{}, encrypted to the key in {KEY_FIELD}.{context}",
        bucket.endpoint, bucket.bucket
    );
    println!(
        "The private key is only on this machine and in the config repository's store: \
         `uz kube vault key FILE` writes a locked copy to keep elsewhere."
    );
    Ok(())
}

/// The S3 key the cluster has already.
async fn cluster_keys(context: &str) -> Result<Option<Keys>> {
    let out = kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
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
    Ok(vault::from_secret(&serde_json::from_str(&out)?))
}

async fn now(context: &str) -> Result<()> {
    let bucket = bucket_of(context)?;
    let keys = read_keys(context)?;
    let last = backups(&bucket, &keys).await?.last().map_or(0, |b| b.taken);
    kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
            "exec",
            &format!("deployment/{NAME}"),
            "-c",
            NAME,
            "--",
            "/bin/sh",
            "-c",
            SNAPSHOT,
        ],
    )
    .await
    .context("copying the database in the vault's pod")?;
    let started = Instant::now();
    loop {
        if let Some(b) = backups(&bucket, &keys).await?.last()
            && b.taken > last
        {
            println!("made {} ({})", b.key, uz::fs::human(b.size));
            return Ok(());
        }
        if started.elapsed() > Duration::from_secs(180) {
            bail!(
                "the database was copied, but no new backup is in the bucket after 3 minutes: \
                 kubectl -n {NAMESPACE} logs deployment/{NAME} -c backup"
            );
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

fn key(context: &str, file: &Path) -> Result<()> {
    if file.exists() {
        bail!("{} is there already", file.display());
    }
    let private = need_private_key(context)?;
    let first = rpassword::prompt_password("A passphrase for the key: ")?;
    if first.chars().count() < 12 {
        bail!("at least 12 characters: whoever finds the file can try as many as they like");
    }
    if rpassword::prompt_password("Again: ")? != first {
        bail!("the two aren't the same");
    }
    let locked = vault::locked(&private, SecretString::from(first))?;
    std::fs::write(file, locked).with_context(|| format!("writing {}", file.display()))?;
    println!(
        "{}: `age -d {}` opens it with the passphrase",
        file.display(),
        file.display()
    );
    Ok(())
}

async fn verify(context: &str, name: Option<&str>) -> Result<()> {
    let bucket = bucket_of(context)?;
    let keys = read_keys(context)?;
    let private = need_private_key(context)?;
    let found = backups(&bucket, &keys).await?;
    let chosen = match name {
        Some(n) => found
            .iter()
            .find(|b| b.key == n)
            .with_context(|| format!("no backup {n} in {}", bucket.bucket))?,
        None => found
            .last()
            .with_context(|| format!("no backups in {} to restore", bucket.bucket))?,
    };
    println!(
        "restoring {} ({} old)",
        chosen.key,
        old(now_secs().saturating_sub(chosen.taken))
    );
    let mut sealed = Vec::new();
    bucket::store(&bucket, &keys)?
        .get(&bucket.bucket, &chosen.key, &mut sealed)
        .await?;
    // Readable by this user only, and gone with `dir`.
    let dir = tempfile::Builder::new().prefix("uz-vault-").tempdir()?;
    vault::unpack(&vault::open(&sealed, private.expose_secret())?, dir.path())?;

    // The tables first, before the server may bring them up to date.
    let mount = format!("{}:/data:Z", dir.path().display());
    let counts = podman(&[
        "run",
        "--rm",
        "-v",
        &mount,
        "docker.io/library/alpine:3.24",
        "/bin/sh",
        "-ec",
        CHECK,
    ])
    .await
    .context("SQLite's check of the database")?;
    let mut lines = counts.lines();
    match lines.next() {
        Some("ok") => println!("SQLite: every page is sound"),
        other => bail!("the database is damaged: {}", other.unwrap_or("no answer")),
    }
    for line in lines {
        println!("  {line}");
    }

    let container = format!("uz-vault-verify-{}", now_secs());
    let outcome = async {
        podman(&[
            "run",
            "-d",
            "--name",
            &container,
            "--network=none",
            "-v",
            &mount,
            "-e",
            "ROCKET_PORT=8080",
            "-e",
            "SIGNUPS_ALLOWED=false",
            IMAGE,
        ])
        .await?;
        let started = Instant::now();
        loop {
            let alive = podman(&[
                "exec",
                &container,
                "curl",
                "-fsS",
                "http://127.0.0.1:8080/alive",
            ])
            .await;
            match alive {
                Ok(_) => return Ok(()),
                Err(_) if started.elapsed() < Duration::from_secs(60) => {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(e) => {
                    let logs = podman(&["logs", "--tail=20", &container])
                        .await
                        .unwrap_or_default();
                    return Err(e.context(format!("Vaultwarden doesn't start on it:\n{logs}")));
                }
            }
        }
    }
    .await;
    podman(&["rm", "-f", "-t", "2", &container]).await?;
    outcome?;
    println!("Vaultwarden starts on it: {} restores", chosen.key);
    Ok(())
}

/// What the throwaway container runs on the restored database: SQLite's
/// own check, then how much is in it. `-readonly`, on a database with no
/// log beside it.
const CHECK: &str = r#"apk add --no-cache -q sqlite >&2
q() { sqlite3 -readonly /data/db.sqlite3 "$1"; }
q 'PRAGMA integrity_check'
for t in users ciphers attachments organizations collections; do
  echo "$t: $(q "SELECT count(*) FROM $t")"
done
echo "attachment files: $(find /data/attachments -type f 2>/dev/null | wc -l)"
"#;

/// Runs podman: its output.
async fn podman(args: &[&str]) -> Result<String> {
    let out = tokio::process::Command::new("podman")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
        .context("running podman, which `verify` starts the throwaway vault with")?;
    if !out.status.success() {
        bail!(
            "podman {}: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// How often the agent looks for a new copy of the database, and how long
/// it waits after a backup that failed.
const LOOK: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_secs(60);

/// When the newest backup's copy was made, and its size, for `/metrics`.
#[derive(Default)]
struct Newest {
    taken: AtomicU64,
    size: AtomicU64,
}

impl Newest {
    fn is(&self, taken: u64, size: u64) {
        self.taken.store(taken, Ordering::Relaxed);
        self.size.store(size, Ordering::Relaxed);
    }

    fn text(&self) -> String {
        format!(
            "# HELP {NEWEST_METRIC} When the newest backup of the vault outside the cluster was made\n\
             # TYPE {NEWEST_METRIC} gauge\n{NEWEST_METRIC} {}\n\
             # HELP {SIZE_METRIC} The size of the newest backup of the vault\n\
             # TYPE {SIZE_METRIC} gauge\n{SIZE_METRIC} {}\n",
            self.taken.load(Ordering::Relaxed),
            self.size.load(Ordering::Relaxed)
        )
    }
}

/// Uploads each new copy of the database in the data folder `data`, with
/// what goes along, encrypted. The bucket itself says which copies are in
/// it, so a restart uploads nothing twice.
async fn agent(data: &Path) -> Result<()> {
    let env = |name: &str| {
        std::env::var(name)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .with_context(|| format!("{name} is not set"))
    };
    let [endpoint, region, name, access_key, secret_key, recipient] = FIELDS.map(|(_, e)| env(e));
    let bucket = Bucket {
        endpoint: endpoint?,
        region: region?,
        bucket: name?,
        ..vault::default_bucket("")
    };
    let keys = Keys {
        access_key: access_key?,
        secret_key: secret_key?,
    };
    let recipient = recipient?;

    let newest = Arc::new(Newest::default());
    let shown = newest.clone();
    let app = Router::new().route(
        "/metrics",
        get(move || {
            let shown = shown.clone();
            async move { shown.text() }
        }),
    );
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", METRICS_PORT)).await?;
    tokio::spawn(async move { axum::serve(listener, app).await });

    let work = async {
        let mut known = false;
        loop {
            let wait = match turn(data, &bucket, &keys, &recipient, &newest, &mut known).await {
                Ok(()) => LOOK,
                Err(e) => {
                    eprintln!("no backup: {e:#}; trying again in {}s", RETRY.as_secs());
                    RETRY
                }
            };
            tokio::time::sleep(wait).await;
        }
    };
    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        () = work => {}
        _ = stop.recv() => {}
    }
    Ok(())
}

async fn turn(
    data: &Path,
    bucket: &Bucket,
    keys: &Keys,
    recipient: &str,
    newest: &Newest,
    known: &mut bool,
) -> Result<()> {
    if !*known {
        if let Some(b) = backups(bucket, keys).await?.last() {
            newest.is(b.taken, b.size);
        }
        *known = true;
    }
    let Some(taken) = vault::copied(data)? else {
        return Ok(());
    };
    if taken <= newest.taken.load(Ordering::Relaxed) {
        return Ok(());
    }
    let sealed = vault::seal(&vault::pack(data)?, recipient)?;
    let (key, size) = (vault::key(taken), sealed.len() as u64);
    bucket::store(bucket, keys)?
        .put(&bucket.bucket, &key, sealed)
        .await?;
    newest.is(taken, size);
    println!("put {key} ({})", uz::fs::human(size));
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
    fn metrics_say_when_the_newest_was_made() {
        let n = Newest::default();
        assert!(n.text().contains(&format!("\n{NEWEST_METRIC} 0\n")));
        n.is(1_798_545_603, 42);
        assert!(
            n.text()
                .contains(&format!("\n{NEWEST_METRIC} 1798545603\n"))
        );
        assert!(n.text().contains(&format!("\n{SIZE_METRIC} 42\n")));
    }
}
