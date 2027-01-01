// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-kube-database`: `uz kube database`, see [`uz::kube::database`].
//! `agent` is the `backup` container beside each database.

use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uz::kube::bucket::{self, Setup};
use uz::kube::cluster::current_context;
use uz::kube::database::{
    self as db, Dump, FIELDS, KEY_FIELD, METRICS_PORT, NEWEST_METRIC, READ_FIELD, SECRET, SERVERS,
    SIZE_METRIC, WRITE_FIELD,
};
use uz::kube::remote::{kubectl, kubectl_stdin};
use uz::kube::roles::databases::{DUMPER, MAKE, NAME};
use uz::kube::snapshot::{Bucket, Keys, STALE_AFTER_SECS, age as old};
use uz::kube::uploads::{self, Backup, Metrics, Source, kept, kept_keys, store};
use uz::kube::vault;

/// The databases' backups in object storage outside the cluster.
///
/// Every hour the console's database (console-db) and IAM's (iam-db) are
/// dumped, encrypted to a public key and put in a bucket of the cluster's
/// own, which keeps two weeks of them. With each goes how many rows every
/// table had and a hash of them, so a restore is compared with the live
/// database, not just started. The cluster can't open a backup, read the
/// bucket or delete from it: the private key (database_backup_key.<context>)
/// and the read key (database_backup_read.<context>) are in the default
/// store of `uz secret`, in the organization --secrets-organization names.
#[derive(Parser)]
#[command(name = "uz kube database", bin_name = "uz kube database", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT", global = true)]
    context: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

const EXAMPLES: &str = "Examples:
  uz kube database apply            make the bucket and the keys, deliver what the cluster needs
  uz kube sync -t databases         run the backups, from then on every hour
  uz kube database                  the newest backup of each database, and how old it is
  uz kube database now              make one of each now, before something risky
  uz kube database verify           restore the newest of each here, and compare every row
  uz kube database restore console-db api --into api_restored
                                    put one back on the live server, beside the one in use";

#[derive(Subcommand)]
enum Command {
    /// The newest backup of each database, how old it is and how many there
    /// are. Read from the bucket itself, so it works without the cluster.
    List {
        /// Every backup, oldest first.
        #[arg(long)]
        all: bool,
    },
    /// Make the bucket, through UpCloud's API: versioned, with a lifecycle
    /// that expires each backup after two weeks, and its users. The key pair
    /// is made once. The cluster gets the public key and an S3 key that puts
    /// and lists, shown not to get or delete; the rest stays in the default
    /// store.
    Apply,
    /// Make a backup now, and wait for it to be in the bucket.
    Now {
        /// The server, console-db or iam-db [default: each].
        server: Option<String>,
    },
    /// Restore a backup here, in a throwaway podman container without a
    /// network, and compare every table's rows with the ones the live
    /// database had. Nothing is left behind.
    Verify {
        /// The server, console-db or iam-db [default: each].
        server: Option<String>,
        /// The backup [default: the newest].
        #[arg(long, requires = "server")]
        backup: Option<String>,
    },
    /// Put a database back on the live server from a backup, as a new one
    /// beside it, and compare every row. The one in use isn't touched:
    /// what reads the new one, and when, is yours to say.
    Restore {
        /// The server, console-db or iam-db.
        server: String,
        /// The database on it, as it's called in the backup.
        database: String,
        /// The new database's name. It can't be there yet.
        #[arg(long, value_name = "NAME")]
        into: String,
        /// The backup [default: the newest].
        #[arg(long)]
        backup: Option<String>,
    },
    /// The `backup` container beside a database.
    #[command(hide = true)]
    Agent { folder: PathBuf, server: String },
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("the databases' backups in object storage outside the cluster");
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(cli)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz kube database: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let _ = rustls_graviola::default_provider().install_default();
    let command = cli.command.unwrap_or(Command::List { all: false });
    if let Command::Agent { folder, server } = command {
        return agent(&folder, &server).await;
    }
    let context = cli.context.map_or_else(current_context, Ok)?;
    match command {
        Command::List { all } => list(&context, all).await,
        Command::Apply => apply(&context).await,
        Command::Now { server } => {
            for server in servers(server.as_deref())? {
                now(&context, server).await?;
            }
            Ok(())
        }
        Command::Verify { server, backup } => {
            for server in servers(server.as_deref())? {
                verify(&context, server, backup.as_deref()).await?;
            }
            Ok(())
        }
        Command::Restore {
            server,
            database,
            into,
            backup,
        } => restore(&context, &server, &database, &into, backup.as_deref()).await,
        Command::Agent { .. } => unreachable!("handled above"),
    }
}

/// The server `name`, or each of them.
fn servers(name: Option<&str>) -> Result<Vec<&str>> {
    match name {
        Some(name) => db::namespace(name).map(|_| vec![name]),
        None => Ok(SERVERS.iter().map(|(_, server)| *server).collect()),
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// The bucket of `context`, its address asked of the provider, and the key
/// that reads it.
async fn reading(context: &str) -> Result<(Bucket, Keys)> {
    let keys = kept_keys(READ_FIELD, context)?.with_context(|| {
        format!(
            "the default store has no {READ_FIELD}.{context}, the key that reads the bucket: \
             name the organization that has it with --secrets-organization, or make one with `uz \
             kube database apply`"
        )
    })?;
    let mut bucket = db::bucket(context);
    let creds = uz::vm::cloud_credentials(&bucket.provider)?;
    let service = cloud::object_storage::find_service(&creds, &bucket.service).await?;
    bucket.endpoint = service
        .and_then(|s| s.endpoint)
        .with_context(|| format!("there is no {} object storage", bucket.service))?;
    Ok((bucket, keys))
}

/// The private key that opens the backups, `None` when there's none yet.
fn private_key(context: &str) -> Result<Option<SecretString>> {
    Ok(kept(KEY_FIELD, context)?
        .as_ref()
        .and_then(Value::as_str)
        .filter(|k| !k.is_empty())
        .map(|k| SecretString::from(k.to_string())))
}

async fn list(context: &str, all: bool) -> Result<()> {
    let (bucket, keys) = reading(context).await?;
    let objects = bucket::objects(&bucket, &keys).await?;
    let now = now_secs();
    for (_, server) in SERVERS {
        let found = db::backups(&objects, server);
        let Some(newest) = found.last() else {
            println!("{server}: no backup yet");
            continue;
        };
        if all {
            for b in &found {
                let age = old(now.saturating_sub(b.taken));
                println!("{}  {:>9}  {age}", b.key, uz::fs::human(b.size));
            }
        }
        let age = now.saturating_sub(newest.taken);
        println!(
            "{server}: {} backups, the newest {} old ({}){}",
            found.len(),
            old(age),
            uz::fs::human(newest.size),
            if age > STALE_AFTER_SECS {
                ": too old, the hourly ones aren't landing"
            } else {
                ""
            }
        );
    }
    println!("in {}/{}", bucket.endpoint, bucket.bucket);
    Ok(())
}

async fn apply(context: &str) -> Result<()> {
    // Before it takes a key that's kept elsewhere for one to make.
    uz::secret::shared::may_keep("", KEY_FIELD)?;
    let mut bucket = db::bucket(context);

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
    bucket.endpoint = service.endpoint.clone().unwrap_or_default();
    let setup = Setup::open(&creds, &service.uuid, &bucket, "database-backups").await?;
    let in_store = kept_keys(WRITE_FIELD, context)?;
    let (user, keys) = setup.writer([in_store.clone()]).await?;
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

    for (namespace, server) in SERVERS {
        let there = kubectl(
            context,
            &[
                "get",
                "namespace",
                namespace,
                "--ignore-not-found",
                "-oname",
            ],
        )
        .await?;
        if there.trim().is_empty() {
            println!("there is no {server} on {context}");
            continue;
        }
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
            &db::secret(namespace, &bucket, &keys, &recipient).to_string(),
        )
        .await?;
        println!(
            "{namespace}/{SECRET}: {}/{}",
            bucket.endpoint, bucket.bucket
        );
    }
    println!("`uz kube sync -t databases` runs the backups");
    Ok(())
}

async fn now(context: &str, server: &str) -> Result<()> {
    let namespace = db::namespace(server)?;
    let (bucket, keys) = reading(context).await?;
    let newest = async || -> Result<Option<Backup>> {
        Ok(db::backups(&bucket::objects(&bucket, &keys).await?, server).pop())
    };
    let last = newest().await?.map_or(0, |b| b.taken);
    let pod = format!("deployment/{NAME}");
    let make = [
        "-n", namespace, "exec", &pod, "-c", DUMPER, "--", "bash", MAKE,
    ];
    kubectl(context, &make)
        .await
        .with_context(|| format!("dumping {server}"))?;
    let started = Instant::now();
    loop {
        if let Some(b) = newest().await?
            && b.taken > last
        {
            println!("made {} ({})", b.key, uz::fs::human(b.size));
            return Ok(());
        }
        if started.elapsed() > Duration::from_secs(180) {
            bail!(
                "{server} was dumped, but no new backup is in the bucket after 3 minutes: kubectl \
                 -n {namespace} logs deployment/{NAME} -c backup"
            );
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// The backup of `server` called `name`, or its newest, opened into `dir`.
async fn fetch(context: &str, server: &str, name: Option<&str>, dir: &Path) -> Result<Dump> {
    let (bucket, keys) = reading(context).await?;
    let private = private_key(context)?
        .with_context(|| format!("the default store has no {KEY_FIELD}.{context}"))?;
    let found = db::backups(&bucket::objects(&bucket, &keys).await?, server);
    let chosen = match name {
        Some(n) => found.iter().find(|b| b.key == n),
        None => found.last(),
    }
    .with_context(|| match name {
        Some(n) => format!("no backup {n} of {server} in {}", bucket.bucket),
        None => format!("no backup of {server} in {}", bucket.bucket),
    })?;
    let age = old(now_secs().saturating_sub(chosen.taken));
    println!("{} ({age} old)", chosen.key);
    let mut sealed = Vec::new();
    bucket::store(&bucket, &keys)?
        .get(&bucket.bucket, &chosen.key, &mut sealed)
        .await?;
    db::unpack(&vault::open(&sealed, private.expose_secret())?, dir)
}

/// A folder only this user reads, gone when it's dropped.
fn folder() -> Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new().prefix("uz-database-").tempdir()?)
}

async fn verify(context: &str, server: &str, backup: Option<&str>) -> Result<()> {
    let (dump, scripts) = (folder()?, folder()?);
    let opened = fetch(context, server, backup, dump.path()).await?;
    std::fs::write(scripts.path().join("restore.sh"), db::RESTORE)?;
    std::fs::write(scripts.path().join("rows.sql"), db::ROWS)?;
    let mount = |dir: &tempfile::TempDir, at: &str| format!("{}:{at}:ro,Z", dir.path().display());
    let out = tokio::process::Command::new("podman")
        .args(["run", "--rm", "--network=none"])
        // The images' postgres, who here is you: the files stay yours only.
        .arg("--userns=keep-id:uid=26,gid=26")
        .args(["-v", &mount(&dump, "/dump"), "-v", &mount(&scripts, "/uz")])
        .args(["--entrypoint", "/bin/bash", &opened.image])
        .arg("/uz/restore.sh")
        .stdin(Stdio::null())
        .output()
        .await
        .context("running podman, which `verify` starts the throwaway server with")?;
    print!("{}", String::from_utf8_lossy(&out.stdout));
    if !out.status.success() {
        bail!(
            "{server} doesn't come back from it: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

async fn restore(
    context: &str,
    server: &str,
    database: &str,
    into: &str,
    backup: Option<&str>,
) -> Result<()> {
    let namespace = db::namespace(server)?;
    if !db::plain(into) {
        bail!("{into:?}: a new database's name is small letters, digits and _, a letter first");
    }
    let dir = folder()?;
    let opened = fetch(context, server, backup, dir.path()).await?;
    if !opened.databases.iter().any(|d| d == database) {
        bail!(
            "there is no {database} in it, only {}",
            opened.databases.join(", ")
        );
    }
    let primary = format!("cnpg.io/cluster={server},cnpg.io/instanceRole=primary");
    let pod = kubectl(
        context,
        &["-n", namespace, "get", "pod", "-l", &primary, "-oname"],
    )
    .await?;
    let pod = pod.trim();
    if pod.is_empty() || pod.contains('\n') {
        bail!("{server} has no primary now");
    }
    let on = async |input: Option<&Path>, command: &[&str]| -> Result<String> {
        let stdin = match input {
            Some(path) => Stdio::from(std::fs::File::open(path)?),
            None => Stdio::null(),
        };
        let out = tokio::process::Command::new("kubectl")
            .args(["--context", context, "-n", namespace, "exec", "-i", pod])
            .args(["-c", "postgres", "--"])
            .args(command)
            .stdin(stdin)
            .output()
            .await
            .context("running kubectl")?;
        if !out.status.success() {
            bail!(
                "{}: {}",
                command.first().unwrap_or(&""),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };

    // It fails when there is one: nothing that's there is written over.
    let owner = format!("--owner={}", opened.owner);
    on(None, &["createdb", "--template=template0", &owner, into]).await?;
    let role = format!("--role={}", opened.owner);
    let filled = async {
        on(
            Some(&dir.path().join(format!("{database}.dump"))),
            &[
                "pg_restore",
                "--exit-on-error",
                "--single-transaction",
                "--no-owner",
                &role,
                "-d",
                into,
            ],
        )
        .await?;
        let rows = dir.path().join("rows.sql");
        std::fs::write(&rows, db::ROWS)?;
        let psql = [
            "psql",
            "-X",
            "-q",
            "-At",
            "-v",
            "ON_ERROR_STOP=1",
            "-d",
            into,
        ];
        let got = on(Some(&rows), &psql).await?;
        let had = std::fs::read_to_string(dir.path().join(format!("{database}.rows")))?;
        if got != had {
            let differ = had.lines().filter(|l| !got.lines().any(|g| g == *l));
            let tables: Vec<&str> = differ.filter_map(|l| l.split(' ').next()).collect();
            bail!("these tables came back different: {}", tables.join(", "));
        }
        Ok(db::counted(&got))
    }
    .await;
    let (tables, rows) = match filled {
        Ok(counted) => counted,
        Err(err) => {
            // Made above, by this run: nothing else is in it.
            on(None, &["dropdb", into]).await?;
            return Err(err.context(format!("{into} is removed again")));
        }
    };
    println!("{server} has {into}: {tables} tables, {rows} rows, as {database} had them");
    Ok(())
}

/// Uploads each new dump in `folder`, encrypted.
async fn agent(folder: &Path, server: &str) -> Result<()> {
    let (bucket, keys, recipient) = uploads::from_env(FIELDS.map(|(_, e)| e))?;
    let (prefix, suffix) = db::around(server);
    let source = Source {
        copied: &|| db::copied(folder),
        pack: &|| db::pack(folder),
        prefix,
        suffix,
    };
    let metrics = Metrics {
        port: METRICS_PORT,
        of: "a database".into(),
        newest: NEWEST_METRIC,
        size: SIZE_METRIC,
        labels: format!("{{database=\"{server}\"}}"),
    };
    uploads::run(&bucket, &keys, &recipient, &source, metrics).await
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
    fn a_server_by_name_or_each() {
        assert_eq!(servers(None).unwrap(), ["console-db", "iam-db"]);
        assert_eq!(servers(Some("iam-db")).unwrap(), ["iam-db"]);
        assert!(servers(Some("forgejo")).is_err());
    }
}
