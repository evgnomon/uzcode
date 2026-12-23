// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The break-glass path's trace (ADR-0004, #207). `uz-iam iam` changes the
//! database straight, run through `kubectl exec` into the iam pod, so what
//! it prints goes to whoever ran it and never to the pod's log. Each
//! change it makes, or tries and can't, is a row of `break_glass`
//! ([`record`]); the serving process writes each row it hasn't yet under
//! [`iam::AUDIT`] ([`log_pending`], every [`EVERY`]), with the time it was
//! made, and so it lands in VictoriaLogs with the management API's calls,
//! where `vmalert-logs` raises `BreakGlass` on it. Should the server be
//! down when it's used, the lines come once it's back.

use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;

/// The message of the audit line, which the alert looks for.
pub const MESSAGE: &str = "break-glass";

/// How often the server looks for rows it hasn't logged.
pub const EVERY: Duration = Duration::from_secs(15);

/// One change made (or tried) on the database straight.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Entry {
    pub id: i64,
    pub at: DateTime<Utc>,
    pub who: String,
    pub what: String,
    pub email: String,
    pub user_id: Option<Uuid>,
    pub outcome: String,
}

/// Puts a change made through `uz-iam iam` in the trace: `who` made it
/// (`command::operator`), `what` it was, on whose account and how it went.
pub async fn record(
    pool: &PgPool,
    who: &str,
    what: &str,
    email: &str,
    user_id: Option<Uuid>,
    outcome: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO break_glass (who, what, email, user_id, outcome)
            VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(who)
    .bind(what)
    .bind(email)
    .bind(user_id)
    .bind(outcome)
    .execute(pool)
    .await?;
    Ok(())
}

/// Writes every row no server has logged yet as a line under
/// [`iam::AUDIT`], and marks it logged; each row is taken by one server
/// alone, however many run. How many it wrote.
pub async fn log_pending(pool: &PgPool) -> Result<usize> {
    let mut entries: Vec<Entry> = sqlx::query_as(
        "UPDATE break_glass SET logged_at = now()
            WHERE id IN (SELECT id FROM break_glass WHERE logged_at IS NULL
                         ORDER BY id FOR UPDATE SKIP LOCKED)
            RETURNING id, at, who, what, email, user_id, outcome",
    )
    .fetch_all(pool)
    .await?;
    entries.sort_by_key(|e| e.id);
    for e in &entries {
        let user = e.user_id.map(|id| id.to_string());
        tracing::warn!(
            target: iam::AUDIT,
            who = e.who,
            what = e.what,
            email = e.email,
            user = user.as_deref().unwrap_or("-"),
            outcome = e.outcome,
            at = %e.at.to_rfc3339(),
            "{MESSAGE}"
        );
    }
    Ok(entries.len())
}

/// Logs what's pending every [`EVERY`], for as long as the server runs.
pub fn spawn(pool: PgPool) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(EVERY);
        loop {
            tick.tick().await;
            if let Err(err) = log_pending(&pool).await {
                tracing::warn!("the break-glass trace isn't logged yet: {err:#}");
            }
        }
    });
}

/// The latest changes made on `user_id`'s account this way, newest first.
pub async fn of_user(pool: &PgPool, user_id: &Uuid) -> Result<Vec<Entry>> {
    Ok(sqlx::query_as(
        "SELECT id, at, who, what, email, user_id, outcome FROM break_glass
            WHERE user_id = $1 ORDER BY at DESC, id DESC LIMIT 20",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?)
}
