// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Schema migrations: every `migrations/NNNN_name.sql`, built into the
//! binary by `build.rs` and applied in order to every database instance.
//!
//! All instances carry the identical schema - what differs is which rows
//! are on which - so the same set is applied to each, taken from static
//! configuration since the shard map can't be read before it exists.
//!
//! They run on every start, and on their own with `uz-agent-api migrate`
//! (`--status` only says where each database is). What has been applied is
//! the `migrations` ledger: one row per migration with the checksum of the
//! file it ran, when, and which instance ran it.
//!
//! Several API instances start at once, and during a rolling deploy old and
//! new builds run side by side, so:
//!
//! - Each database is upgraded under a PostgreSQL advisory lock. One
//!   instance applies what is pending; the others wait for it, then find
//!   nothing left to do.
//! - Each migration is a transaction of its own, ledger row included, with
//!   a `lock_timeout` so a busy table can't stall the site behind it. A
//!   failure leaves the database at the last migration that went in, and
//!   the next start carries on from there.
//! - A build that finds migrations newer than any it knows still starts:
//!   that is the old replica during a rollout. So a migration only ever
//!   adds what the running build can live without (expand), and what goes
//!   away goes in a later release (contract).
//! - It refuses to start when an applied file was edited (its checksum
//!   changed), when the database has a migration the build doesn't know in
//!   among ones it does, or when one is missing before ones that are
//!   applied: each means the history was rewritten.
//!
//! A database the earlier Alembic setup made is adopted on first sight:
//! every migration up to its `alembic_version` is entered in the ledger,
//! and `alembic_version` is dropped.

use std::env;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::{Connection, Postgres, Transaction};

use crate::config::Settings;
use crate::db;

// Advisory lock id held while a database is migrated. Any fixed 64-bit
// integer works - it just has to be the same one in every instance.
const MIGRATION_LOCK_ID: i64 = 0x7245_5341_4E41_4B00;

/// How long a migration may wait for a lock on a table in use before it
/// gives up, rather than holding up every query queued behind it.
const LOCK_TIMEOUT: &str = "SET LOCAL lock_timeout = '60s'";

/// How long to keep trying to reach a database that is still starting.
const CONNECT_ATTEMPTS: u32 = 30;
const CONNECT_PAUSE: Duration = Duration::from_secs(2);

const LEDGER: &str = "CREATE TABLE IF NOT EXISTS migrations (
    version    text PRIMARY KEY,
    checksum   text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now(),
    applied_by text NOT NULL
)";

#[derive(Debug)]
pub struct Migration {
    /// The file's name without `.sql`, e.g. `0001_init`.
    pub version: &'static str,
    pub sql: &'static str,
}

impl Migration {
    fn checksum(&self) -> String {
        Sha256::digest(self.sql.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// Every migration this build has, in order.
pub const MIGRATIONS: &[Migration] = include!(concat!(env!("OUT_DIR"), "/migrations.rs"));

/// A row of the ledger.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
struct Applied {
    version: String,
    checksum: String,
}

/// What a database needs from this build.
#[derive(Debug)]
struct Plan<'a> {
    pending: Vec<&'a Migration>,
    /// Applied migrations newer than this build's last one.
    newer: Vec<String>,
}

/// Compare what is applied with what this build has.
fn plan<'a>(known: &'a [Migration], applied: &[Applied]) -> Result<Plan<'a>> {
    let head = known.last().map(|m| m.version).unwrap_or_default();
    let mut newer = Vec::new();
    for a in applied {
        match known.iter().find(|m| m.version == a.version) {
            Some(m) if m.checksum() != a.checksum => bail!(
                "migration {} was changed after it was applied; put the change back and add \
                 it as a new migration instead",
                a.version
            ),
            Some(_) => {}
            None if a.version.as_str() > head => newer.push(a.version.clone()),
            None => bail!(
                "the database has migration {} applied, which this build doesn't have; was it \
                 renamed or removed?",
                a.version
            ),
        }
    }
    let pending: Vec<_> = known
        .iter()
        .filter(|m| !applied.iter().any(|a| a.version == m.version))
        .collect();
    let last_applied = applied.iter().map(|a| a.version.as_str()).max();
    if let (Some(first), Some(last)) = (pending.first(), last_applied)
        && first.version < last
    {
        bail!(
            "migration {} is not applied, but the later {last} is; renumber it to come after \
             {last}",
            first.version
        );
    }
    newer.sort();
    Ok(Plan { pending, newer })
}

/// Bring every configured database instance up to date.
pub async fn run(settings: &Settings) -> Result<()> {
    let applied_by = applied_by(settings);
    for (partition, url) in db::configured_urls(settings) {
        let label = partition.as_deref().unwrap_or("main");
        let mut conn = connect(label, &url).await?;
        let applied = upgrade(&mut conn, MIGRATIONS, &applied_by)
            .await
            .with_context(|| format!("migrating the {label} database"))?;
        if applied.is_empty() {
            tracing::info!("The {label} database is up to date");
        }
        conn.close().await?;
    }
    Ok(())
}

/// Say where every configured database is, without changing any.
pub async fn status(settings: &Settings) -> Result<()> {
    for (partition, url) in db::configured_urls(settings) {
        let label = partition.as_deref().unwrap_or("main");
        let mut conn = connect(label, &url).await?;
        let applied = applied(&mut conn, MIGRATIONS).await?;
        let plan = plan(MIGRATIONS, &applied).with_context(|| format!("the {label} database"))?;
        let at = applied
            .last()
            .map(|a| a.version.as_str())
            .unwrap_or("nothing");
        println!("{label}: {} applied, at {at}", applied.len());
        for m in &plan.pending {
            println!("  pending {}", m.version);
        }
        for v in &plan.newer {
            println!("  newer than this build: {v}");
        }
        conn.close().await?;
    }
    Ok(())
}

async fn connect(label: &str, url: &str) -> Result<PgConnection> {
    let options: PgConnectOptions = db::driver_url(url)
        .parse()
        .with_context(|| format!("the {label} database URL"))?;
    let mut attempt = 1;
    loop {
        match PgConnection::connect_with(&options).await {
            Ok(conn) => return Ok(conn),
            Err(sqlx::Error::Database(err)) if err.code().as_deref() == Some(NO_DATABASE) => {
                create_database(&options)
                    .await
                    .with_context(|| format!("creating the {label} database"))?;
            }
            Err(err) if attempt < CONNECT_ATTEMPTS => {
                tracing::info!("Waiting for the {label} database: {err}");
                tokio::time::sleep(CONNECT_PAUSE).await;
                attempt += 1;
            }
            Err(err) => {
                return Err(err).with_context(|| format!("connecting to the {label} database"));
            }
        }
    }
}

/// PostgreSQL's "database does not exist".
const NO_DATABASE: &str = "3D000";

/// Make the database `options` names, through the server's `postgres`
/// database, so a new deployment needs nothing done by hand. Another
/// instance making it first is fine.
async fn create_database(options: &PgConnectOptions) -> Result<()> {
    let name = options
        .get_database()
        .context("the database URL names no database")?
        .to_string();
    let mut admin = PgConnection::connect_with(&options.clone().database("postgres")).await?;
    let quoted = format!("\"{}\"", name.replace('"', "\"\""));
    match sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {quoted}")))
        .execute(&mut admin)
        .await
    {
        Ok(_) => tracing::info!("Created the database {name}"),
        Err(sqlx::Error::Database(err)) if err.code().as_deref() == Some("42P04") => {}
        Err(err) => return Err(err.into()),
    }
    admin.close().await?;
    Ok(())
}

/// Who the ledger says applied a migration: the instance's name, else the
/// host's.
fn applied_by(settings: &Settings) -> String {
    [Some(settings.node_name.clone()), env::var("HOSTNAME").ok()]
        .into_iter()
        .flatten()
        .map(|name| name.trim().to_string())
        .find(|name| !name.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

/// Apply what is pending to one database, waiting for any other instance
/// doing the same. Returns the versions applied.
async fn upgrade(
    conn: &mut PgConnection,
    known: &[Migration],
    applied_by: &str,
) -> Result<Vec<String>> {
    // A session lock, not a transaction's: it has to span one transaction
    // per migration.
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(MIGRATION_LOCK_ID)
        .fetch_one(&mut *conn)
        .await?;
    if !locked {
        tracing::info!("Another instance is migrating this database; waiting for it");
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(MIGRATION_LOCK_ID)
            .execute(&mut *conn)
            .await?;
    }
    let result = upgrade_locked(conn, known, applied_by).await;
    // Also released when the connection closes, should this fail.
    let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(MIGRATION_LOCK_ID)
        .execute(&mut *conn)
        .await;
    result
}

async fn upgrade_locked(
    conn: &mut PgConnection,
    known: &[Migration],
    applied_by: &str,
) -> Result<Vec<String>> {
    sqlx::raw_sql(LEDGER).execute(&mut *conn).await?;
    adopt_alembic(conn, known).await?;
    let applied = read_ledger(conn).await?;
    let plan = plan(known, &applied)?;
    if !plan.newer.is_empty() {
        tracing::warn!(
            "The database has migrations newer than this build ({}); carrying on, as they \
             only add to the schema",
            plan.newer.join(", ")
        );
    }

    let mut done = Vec::new();
    for migration in plan.pending {
        tracing::info!("Applying migration {}", migration.version);
        let mut tx = conn.begin().await?;
        sqlx::raw_sql(LOCK_TIMEOUT).execute(&mut *tx).await?;
        before(migration.version, &mut tx).await?;
        sqlx::raw_sql(migration.sql)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("applying migration {}", migration.version))?;
        sqlx::query("INSERT INTO migrations (version, checksum, applied_by) VALUES ($1, $2, $3)")
            .bind(migration.version)
            .bind(migration.checksum())
            .bind(applied_by)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        done.push(migration.version.to_string());
    }
    Ok(done)
}

async fn read_ledger(conn: &mut PgConnection) -> Result<Vec<Applied>> {
    Ok(
        sqlx::query_as("SELECT version, checksum FROM migrations ORDER BY version")
            .fetch_all(&mut *conn)
            .await?,
    )
}

/// What a database has applied, read without changing it: the ledger, or
/// what an Alembic-made database's revision amounts to.
async fn applied(conn: &mut PgConnection, known: &[Migration]) -> Result<Vec<Applied>> {
    if has_table(conn, "migrations").await? {
        return read_ledger(conn).await;
    }
    alembic_applied(conn, known).await
}

async fn has_table(conn: &mut PgConnection, table: &str) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(table)
        .fetch_one(&mut *conn)
        .await?)
}

/// The migrations up to an Alembic-made database's revision, as ledger
/// rows; none if there is no `alembic_version`.
async fn alembic_applied(conn: &mut PgConnection, known: &[Migration]) -> Result<Vec<Applied>> {
    if !has_table(conn, "alembic_version").await? {
        return Ok(Vec::new());
    }
    let revision: Option<String> = sqlx::query_scalar("SELECT version_num FROM alembic_version")
        .fetch_optional(&mut *conn)
        .await?;
    let Some(revision) = revision else {
        return Ok(Vec::new());
    };
    let Some(index) = known.iter().position(|m| m.version == revision) else {
        bail!("the database is at Alembic revision {revision:?}, which this build doesn't have");
    };
    Ok(known[..=index]
        .iter()
        .map(|m| Applied {
            version: m.version.to_string(),
            checksum: m.checksum(),
        })
        .collect())
}

/// Enter an Alembic-made database's history in the ledger and drop
/// `alembic_version`, in one go.
async fn adopt_alembic(conn: &mut PgConnection, known: &[Migration]) -> Result<()> {
    if !has_table(conn, "alembic_version").await? {
        return Ok(());
    }
    let adopted = alembic_applied(conn, known).await?;
    let mut tx = conn.begin().await?;
    for a in &adopted {
        sqlx::query(
            "INSERT INTO migrations (version, checksum, applied_by) VALUES ($1, $2, 'alembic') \
             ON CONFLICT (version) DO NOTHING",
        )
        .bind(&a.version)
        .bind(&a.checksum)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::raw_sql("DROP TABLE alembic_version")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if let Some(last) = adopted.last() {
        tracing::info!("Adopted the Alembic history, up to {}", last.version);
    }
    Ok(())
}

/// Data steps a migration needs from the environment, run just before its
/// SQL.
async fn before(revision: &str, tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    if revision == "0012_tasks_partition_on_assignee" {
        // Tasks with a null assignee belonged to the main API instance by the
        // old convention. `UZCODE_AGENT_MAIN_NODE_NAME` names it explicitly;
        // failing that, a single-instance deployment's own name is the same
        // answer. Whatever is left unassigned is deleted by the migration.
        let main_node = ["UZCODE_AGENT_MAIN_NODE_NAME", "UZCODE_AGENT_NODE_NAME"]
            .iter()
            .filter_map(|name| env::var(name).ok())
            .map(|name| name.trim().to_string())
            .find(|name| !name.is_empty());
        if let Some(node) = main_node {
            sqlx::query("UPDATE tasks SET assignee = $1 WHERE assignee IS NULL")
                .bind(node)
                .execute(&mut **tx)
                .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use uuid::Uuid;

    use super::*;
    use crate::environment::EnvironmentId;
    use crate::store::{NewHost, hash};
    use crate::testing;

    const A: Migration = Migration {
        version: "0001_a",
        sql: "CREATE TABLE a (id int)",
    };
    const B: Migration = Migration {
        version: "0002_b",
        sql: "CREATE TABLE b (id int)",
    };
    const C: Migration = Migration {
        version: "0003_c",
        sql: "CREATE TABLE c (id int)",
    };

    fn ok(m: &Migration) -> Applied {
        Applied {
            version: m.version.into(),
            checksum: m.checksum(),
        }
    }

    fn versions(plan: &Plan<'_>) -> Vec<&'static str> {
        plan.pending.iter().map(|m| m.version).collect()
    }

    #[test]
    fn the_built_in_migrations_are_in_order() {
        assert!(MIGRATIONS.len() >= 12);
        assert_eq!(MIGRATIONS[0].version, "0001_init");
        assert!(MIGRATIONS.windows(2).all(|w| w[0].version < w[1].version));
    }

    #[test]
    fn an_empty_database_gets_everything() {
        let plan = plan(&[A, B], &[]).unwrap();
        assert_eq!(versions(&plan), ["0001_a", "0002_b"]);
    }

    #[test]
    fn only_what_is_missing_is_pending() {
        let plan = plan(&[A, B, C], &[ok(&A)]).unwrap();
        assert_eq!(versions(&plan), ["0002_b", "0003_c"]);
        assert!(plan.newer.is_empty());
    }

    #[test]
    fn an_older_build_starts_on_a_newer_schema() {
        let plan = plan(&[A], &[ok(&A), ok(&B)]).unwrap();
        assert!(plan.pending.is_empty());
        assert_eq!(plan.newer, ["0002_b"]);
    }

    #[test]
    fn an_edited_migration_is_refused() {
        let mut edited = ok(&A);
        edited.checksum = "0".repeat(64);
        let err = plan(&[A, B], &[edited]).unwrap_err().to_string();
        assert!(err.contains("changed after it was applied"), "{err}");
    }

    #[test]
    fn an_unknown_migration_among_known_ones_is_refused() {
        let gone = Applied {
            version: "0001_gone".into(),
            checksum: String::new(),
        };
        let err = plan(&[A, B], &[gone]).unwrap_err().to_string();
        assert!(err.contains("which this build doesn't have"), "{err}");
    }

    #[test]
    fn a_migration_missing_before_applied_ones_is_refused() {
        let err = plan(&[A, B, C], &[ok(&A), ok(&C)]).unwrap_err().to_string();
        assert!(err.contains("0002_b is not applied"), "{err}");
    }

    async fn fresh_database() -> Option<PgConnectOptions> {
        crate::testing::fresh_database()
            .await
            .map(|(_, options)| options)
    }

    async fn ledger(options: &PgConnectOptions) -> Vec<(String, String)> {
        let mut conn = PgConnection::connect_with(options).await.unwrap();
        sqlx::query_as("SELECT version, applied_by FROM migrations ORDER BY version")
            .fetch_all(&mut conn)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn racing_instances_apply_each_migration_once() {
        let Some(options) = fresh_database().await else {
            return;
        };
        let runs = (0..6).map(|i| {
            let options = options.clone();
            tokio::spawn(async move {
                let mut conn = PgConnection::connect_with(&options).await.unwrap();
                upgrade(&mut conn, MIGRATIONS, &format!("api-{i}"))
                    .await
                    .unwrap()
            })
        });
        let mut applied: Vec<String> = Vec::new();
        for run in runs.collect::<Vec<_>>() {
            applied.extend(run.await.unwrap());
        }
        applied.sort();
        let all: Vec<String> = MIGRATIONS.iter().map(|m| m.version.to_string()).collect();
        assert_eq!(
            applied, all,
            "each migration is applied by exactly one instance"
        );
        assert_eq!(ledger(&options).await.len(), MIGRATIONS.len());

        let mut conn = PgConnection::connect_with(&options).await.unwrap();
        assert!(
            upgrade(&mut conn, MIGRATIONS, "api-9")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_alembic_database_is_adopted() {
        let Some(options) = fresh_database().await else {
            return;
        };
        let mut conn = PgConnection::connect_with(&options).await.unwrap();
        let (old, new) = MIGRATIONS.split_at(5);
        for m in old {
            sqlx::raw_sql(m.sql).execute(&mut conn).await.unwrap();
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE TABLE alembic_version (version_num varchar(32) PRIMARY KEY);
             INSERT INTO alembic_version VALUES ('{}')",
            old.last().unwrap().version
        )))
        .execute(&mut conn)
        .await
        .unwrap();

        let applied = upgrade(&mut conn, MIGRATIONS, "api-1").await.unwrap();
        let expected: Vec<String> = new.iter().map(|m| m.version.to_string()).collect();
        assert_eq!(applied, expected);
        assert!(!has_table(&mut conn, "alembic_version").await.unwrap());
        let ledger = ledger(&options).await;
        assert_eq!(ledger.len(), MIGRATIONS.len());
        assert_eq!(ledger[0].1, "alembic");
    }

    /// Keys made before keys carried permissions get `hosts.enroll` only;
    /// sessions carry everything still (#166).
    #[tokio::test]
    async fn keys_from_before_get_hosts_enroll_only() {
        let Some(options) = fresh_database().await else {
            return;
        };
        let mut conn = PgConnection::connect_with(&options).await.unwrap();
        let at = MIGRATIONS
            .iter()
            .position(|m| m.version == "0024_api_key_permissions")
            .unwrap();
        let (old, _) = MIGRATIONS.split_at(at);
        upgrade(&mut conn, old, "old").await.unwrap();
        sqlx::raw_sql(
            "INSERT INTO api_keys (key_hash, user_id, label, created_at, expires_at) VALUES
                 ('key', gen_random_uuid(), 'laptop', now(), NULL),
                 ('session', gen_random_uuid(), 'session', now(), now() + interval '30 days')",
        )
        .execute(&mut conn)
        .await
        .unwrap();
        upgrade(&mut conn, MIGRATIONS, "new").await.unwrap();
        let rows: Vec<(String, bool, Vec<String>, bool)> = sqlx::query_as(
            "SELECT key_hash, session, permissions, legacy FROM api_keys ORDER BY key_hash",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap();
        assert_eq!(
            rows,
            [
                ("key".into(), false, vec!["hosts.enroll".into()], true),
                ("session".into(), true, vec![], false),
            ]
        );
    }

    /// What the build before environments writes for `user`: one of
    /// everything they can own, `who` in its names. The host's secret and
    /// an enrolment token still open come back.
    async fn own_things(conn: &mut PgConnection, user: Uuid, who: &str) -> (String, String) {
        let shard = db::virtual_shard_uuid(&user);
        let secret = format!("{shard:04x}.secret-of-{who}");
        let token = format!("{shard:04x}.token-of-{who}");
        let task = Uuid::new_v4();
        for sql in [
            "INSERT INTO provider_credentials
                 (user_id, provider, credentials_encrypted, created_at, updated_at, last_used_at)
             VALUES ($1, 'hetzner', $2, now(), now(), now())
             ON CONFLICT (user_id, provider) DO UPDATE SET
                 credentials_encrypted = EXCLUDED.credentials_encrypted",
            "INSERT INTO servers (id, user_id, provider, provider_server_id, type, name, status,
                                  created_at, updated_at)
             VALUES (gen_random_uuid(), $1, 'hetzner', $2, 'x1-fsn', $2, 'running', now(), now())",
        ] {
            sqlx::query(sql)
                .bind(user)
                .bind(who)
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO hosts (id, user_id, name, machine_id, secret_hash, last_seen_at,
                                created_at)
             VALUES (gen_random_uuid(), $1, $2, $2, $3, now(), now())",
        )
        .bind(user)
        .bind(who)
        .bind(hash(&secret))
        .execute(&mut *conn)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO host_enrollments (token_hash, user_id, expires_at, created_at)
             VALUES ($1, $2, now() + interval '1 hour', now())",
        )
        .bind(hash(&token))
        .bind(user)
        .execute(&mut *conn)
        .await
        .unwrap();
        for sql in [
            "INSERT INTO tasks (id, user_id, kind, assignee, state, resources, payload,
                                created_at, updated_at)
             VALUES ($1, $2, 'create_server', 'elsewhere', 'requested', '[]', '{}', now(), now())",
            "INSERT INTO user_tasks (task_id, user_id, assignee, created_at)
             VALUES ($1, $2, 'elsewhere', now())",
        ] {
            sqlx::query(sql)
                .bind(task)
                .bind(user)
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        (secret, token)
    }

    async fn make_user(conn: &mut PgConnection, who: &str) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO users (id, email, username, created_at) VALUES ($1, $2, $3, now())",
        )
        .bind(id)
        .bind(format!("{who}@example.com"))
        .bind(who)
        .execute(&mut *conn)
        .await
        .unwrap();
        id
    }

    /// `user` has exactly the things [`own_things`] made as `who`, through
    /// the API, and the host they had calls home with the secret it has.
    async fn has_their_things(app: &Arc<crate::App>, user: &Uuid, who: &str, secret: &str) {
        let store = &app.store;
        testing::grant(store, user, "member").await;
        let key = testing::session(store, user).await;
        let get = async |path: &str| {
            let request = Request::get(path).header("x-api-key", &key);
            let answer = testing::request_app(app, request.body(Body::empty()).unwrap()).await;
            assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.body);
            answer.body
        };
        let hosts = get("/hosts").await;
        assert_eq!(hosts["total"], 1);
        assert_eq!(hosts["hosts"][0]["name"], who);
        let servers = get("/servers").await;
        assert_eq!(servers["servers"].as_array().unwrap().len(), 1);
        assert_eq!(servers["servers"][0]["name"], who);
        assert_eq!(get("/tasks").await["tasks"].as_array().unwrap().len(), 1);
        let environment = EnvironmentId::first_of(user);
        let provider_key = store.get_provider_credentials(&environment, "hetzner");
        assert_eq!(provider_key.await.unwrap().as_deref(), Some(who));

        let request = Request::post("/hosts/heartbeat")
            .header("authorization", format!("Bearer {secret}"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"version": "after-the-move"}"#))
            .unwrap();
        let beat = testing::request_app(app, request).await;
        assert!(beat.status.is_success(), "{} {}", beat.status, beat.body);
        let hosts = get("/hosts").await;
        assert_eq!(hosts["hosts"][0]["version"], "after-the-move");
        let host = store.host_by_secret(secret).await.unwrap().unwrap();
        assert_eq!(host.environment_id, environment);
    }

    /// Everyone's things end up in their own first environment, none
    /// missing, and a host set up before the move still connects (ADR-0008).
    #[tokio::test]
    async fn what_people_own_moves_to_their_first_environment() {
        let Some((url, options)) = testing::fresh_database().await else {
            return;
        };
        let mut conn = PgConnection::connect_with(&options).await.unwrap();
        let at = MIGRATIONS
            .iter()
            .position(|m| m.version == "0047_environments")
            .unwrap();
        upgrade(&mut conn, &MIGRATIONS[..at], "old").await.unwrap();
        let ada = make_user(&mut conn, "ada").await;
        let bob = make_user(&mut conn, "bob").await;
        let (adas_secret, adas_token) = own_things(&mut conn, ada, "ada").await;
        let (bobs_secret, _) = own_things(&mut conn, bob, "bob").await;

        let t = testing::app_on(url, |_| {}).await;
        let app = &t.app;
        has_their_things(app, &ada, "ada", &adas_secret).await;
        has_their_things(app, &bob, "bob", &bobs_secret).await;
        let environments: Vec<(Uuid, String)> =
            sqlx::query_as("SELECT id, name FROM environments ORDER BY name")
                .fetch_all(&mut conn)
                .await
                .unwrap();
        assert_eq!(environments, [(ada, "ada".into()), (bob, "bob".into())]);
        let grants: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
            "SELECT environment_id, user_id, role FROM environment_grants ORDER BY user_id",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap();
        let mut owners = [(ada, ada, "owner".into()), (bob, bob, "owner".into())];
        owners.sort();
        assert_eq!(grants, owners);

        // A token handed out before the move still takes a host in, and the
        // same machine gets its row back.
        let machine = |machine_id| NewHost {
            name: "ada-2",
            machine_id,
            version: "1",
            arch: "x86_64",
            os: "Debian",
            ip: None,
        };
        let (host, _) = app
            .store
            .register_host(&adas_token, machine("ada"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(host.environment_id, EnvironmentId::first_of(&ada));
        let hosts: i64 = sqlx::query_scalar("SELECT count(*) FROM hosts")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(hosts, 2);
    }

    /// A key from before keys had an environment is for its maker's first
    /// one, and so is one the build before makes during the rollout; a
    /// session is for none. Everyone finds their environment.
    #[tokio::test]
    async fn keys_from_before_are_for_their_makers_first_environment() {
        let Some(options) = fresh_database().await else {
            return;
        };
        let mut conn = PgConnection::connect_with(&options).await.unwrap();
        let at = MIGRATIONS
            .iter()
            .position(|m| m.version.ends_with("_api_key_environments"))
            .unwrap();
        upgrade(&mut conn, &MIGRATIONS[..at], "old").await.unwrap();
        let ada = make_user(&mut conn, "ada").await;
        let make = "INSERT INTO api_keys (key_hash, user_id, label, created_at, session)
                    VALUES ($1, $2, 'x', now(), $3)";
        for (key, session) in [("1-key", false), ("2-session", true)] {
            let made = sqlx::query(make).bind(key).bind(ada).bind(session);
            made.execute(&mut conn).await.unwrap();
        }
        upgrade(&mut conn, MIGRATIONS, "new").await.unwrap();
        let bob = make_user(&mut conn, "bob").await;
        for (key, session) in [("3-key", false), ("4-session", true)] {
            let made = sqlx::query(make).bind(key).bind(bob).bind(session);
            made.execute(&mut conn).await.unwrap();
        }
        let keys: Vec<(String, Option<Uuid>)> =
            sqlx::query_as("SELECT key_hash, environment_id FROM api_keys ORDER BY key_hash")
                .fetch_all(&mut conn)
                .await
                .unwrap();
        let want = [
            ("1-key", Some(ada)),
            ("2-session", None),
            ("3-key", Some(bob)),
            ("4-session", None),
        ];
        assert_eq!(keys, want.map(|(key, of)| (key.to_string(), of)));
        let mut listed: Vec<(Uuid, Uuid)> =
            sqlx::query_as("SELECT user_id, environment_id FROM user_environments")
                .fetch_all(&mut conn)
                .await
                .unwrap();
        let mut want = [(ada, ada), (bob, bob)];
        listed.sort();
        want.sort();
        assert_eq!(listed, want);
    }

    /// During a rollout the build before environments still runs, on the
    /// new schema: who it signs up and what it writes is in the right
    /// environment too, and it can read what the new one writes.
    #[tokio::test]
    async fn the_build_before_environments_writes_into_them_too() {
        let Some((url, options)) = testing::fresh_database().await else {
            return;
        };
        let t = testing::app_on(url, |_| {}).await;
        let mut conn = PgConnection::connect_with(&options).await.unwrap();
        let ada = make_user(&mut conn, "ada").await;
        let (secret, token) = own_things(&mut conn, ada, "ada").await;
        has_their_things(&t.app, &ada, "ada", &secret).await;

        let machine = NewHost {
            name: "ada-2",
            machine_id: "ada-2",
            version: "1",
            arch: "x86_64",
            os: "Debian",
            ip: None,
        };
        t.app
            .store
            .register_host(&token, machine)
            .await
            .unwrap()
            .unwrap();
        let hosts: i64 = sqlx::query_scalar("SELECT count(*) FROM hosts WHERE user_id = $1")
            .bind(ada)
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(hosts, 2);

        // Someone who picks a username later gives their environment its
        // name then; one it has stays.
        let bare = testing::bare_user(&t.app.store).await;
        for username in ["eve", "mallory"] {
            t.app
                .store
                .mirror(&bare, None, Some(username))
                .await
                .unwrap();
        }
        let name: Option<String> =
            sqlx::query_scalar("SELECT name FROM environments WHERE id = $1")
                .bind(bare)
                .fetch_one(&mut conn)
                .await
                .unwrap();
        assert_eq!(name.as_deref(), Some("eve"));

        // It goes with its user, unless someone else owns it too.
        sqlx::query(
            "INSERT INTO environment_grants (environment_id, user_id, role, granted_by)
             VALUES ($1, $2, 'owner', 'test')",
        )
        .bind(bare)
        .bind(ada)
        .execute(&mut conn)
        .await
        .unwrap();
        for (user, left) in [(ada, 0), (bare, 1)] {
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user)
                .execute(&mut conn)
                .await
                .unwrap();
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM environments WHERE id = $1")
                .bind(user)
                .fetch_one(&mut conn)
                .await
                .unwrap();
            assert_eq!(n, left);
        }
    }

    /// With people on two databases, each one's environment is where they
    /// are, so a host's secret made before still finds its row.
    #[tokio::test]
    async fn environments_are_on_the_database_their_users_are_on() {
        let (Some((url, main)), Some((_, other))) = (
            testing::fresh_database().await,
            testing::fresh_database().await,
        ) else {
            return;
        };
        let shard = format!(
            "{}:{}/{}",
            other.get_host(),
            other.get_port(),
            other.get_database().unwrap()
        );
        let t = testing::app_on(url, |settings| {
            settings.shards.insert("b".into(), shard);
        })
        .await;
        let store = &t.app.store;
        // As the first start after the move finds it: people on both, and
        // no map for environments yet.
        let mut conn = PgConnection::connect_with(&main).await.unwrap();
        let mut people = Vec::new();
        for i in 0..8 {
            let who = format!("user-{i}");
            let id = Uuid::new_v4();
            store.mirror(&id, None, Some(&who)).await.unwrap();
            let on_main = store.db().partition_for_user(&id).await.unwrap().is_none();
            let options = if on_main { &main } else { &other };
            let mut there = PgConnection::connect_with(options).await.unwrap();
            let (secret, _) = own_things(&mut there, id, &who).await;
            people.push((id, secret, on_main));
        }
        assert!(people.iter().any(|p| p.2) && people.iter().any(|p| !p.2));
        sqlx::query(r#"DELETE FROM shard_ranges WHERE "table" = 'environments'"#)
            .execute(&mut conn)
            .await
            .unwrap();
        store.db().seed_shard_ranges().await.unwrap();
        for (id, secret, _) in &people {
            let host = store.host_by_secret(secret).await.unwrap().unwrap();
            assert_eq!(host.environment_id, EnvironmentId::first_of(id));
        }
    }

    #[tokio::test]
    async fn an_older_build_leaves_a_newer_schema_alone() {
        let Some(options) = fresh_database().await else {
            return;
        };
        let mut conn = PgConnection::connect_with(&options).await.unwrap();
        upgrade(&mut conn, &[A, B], "new").await.unwrap();
        assert!(upgrade(&mut conn, &[A], "old").await.unwrap().is_empty());
        let err = upgrade(&mut conn, &[A, C], "odd").await.unwrap_err();
        assert!(
            err.to_string().contains("which this build doesn't have"),
            "{err}"
        );
    }
}
