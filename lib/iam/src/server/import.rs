// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-iam import-api URL...`: the accounts of uz-agent-api's databases
//! (its main one and each shard: every one holds its own users' rows) into
//! IAM's, keeping each user's id, so the `sub` of IAM's tokens is the
//! `user_id` the API's rows already carry.
//!
//! What comes over, for each account with an email: the email, username
//! and password hash, its roles and groups, and its subscription. Until
//! #171 makes IAM the one place, the API is where accounts change, so
//! running it again brings IAM up to date: an account it has already moves
//! to the API's email, username and password, and its roles and groups
//! become the API's. Sessions stay behind (they're the API's cookies, on
//! another domain), and so do the short-lived codes. An IAM identity
//! that has an API account's email or username under another id is left
//! alone and named.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use super::store::Store;

/// What one source came to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Imported {
    pub new: usize,
    pub updated: usize,
    /// Accounts without an email: phone accounts from before #161.
    pub no_email: usize,
    /// `email (id)` of each account an IAM identity stands in the way of.
    pub conflicts: Vec<String>,
}

type UserRow = (
    Uuid,
    Option<String>,
    Option<String>,
    Option<String>,
    DateTime<Utc>,
);
type RoleRow = (Uuid, String, Option<DateTime<Utc>>, String, DateTime<Utc>);
type GroupRow = (Uuid, String, String, DateTime<Utc>);
type SubscriptionRow = (
    Uuid,
    String,
    Option<String>,
    String,
    Option<DateTime<Utc>>,
    bool,
    DateTime<Utc>,
);

/// Bring IAM up to date with the API database at `source`.
pub async fn import(store: &Store, source: &PgPool) -> Result<Imported> {
    let users: Vec<UserRow> = sqlx::query_as(
        "SELECT id, email, username, password_hash, created_at FROM users ORDER BY created_at",
    )
    .fetch_all(source)
    .await
    .context("reading the API's users")?;
    let roles: Vec<RoleRow> =
        sqlx::query_as("SELECT user_id, role, until, granted_by, granted_at FROM user_roles")
            .fetch_all(source)
            .await
            .context("reading the API's user_roles")?;
    let groups: Vec<GroupRow> =
        sqlx::query_as("SELECT user_id, group_name, granted_by, granted_at FROM group_members")
            .fetch_all(source)
            .await
            .context("reading the API's group_members")?;
    let subscriptions: Vec<SubscriptionRow> = sqlx::query_as(
        "SELECT user_id, stripe_customer_id, stripe_subscription_id, status,
                current_period_end, cancel_at_period_end, updated_at
           FROM subscriptions",
    )
    .fetch_all(source)
    .await
    .context("reading the API's subscriptions")?;
    let known_roles: Vec<String> = iam::roles(&store.pool)
        .await?
        .into_iter()
        .map(|r| r.name)
        .collect();
    let known_groups: Vec<String> = iam::groups(&store.pool)
        .await?
        .into_iter()
        .map(|g| g.name)
        .collect();

    let mut done = Imported::default();
    let mut tx = store.pool.begin().await?;
    for (id, email, username, password_hash, created_at) in users {
        let Some(email) = email.filter(|e| !e.is_empty()) else {
            done.no_email += 1;
            continue;
        };
        // Someone else here with the address or the name.
        let other: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM users WHERE id <> $1 AND (email = $2 OR username = $3) LIMIT 1",
        )
        .bind(id)
        .bind(&email)
        .bind(&username)
        .fetch_optional(&mut *tx)
        .await?;
        if other.is_some() {
            done.conflicts.push(format!("{email} ({id})"));
            continue;
        }
        let existed: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO users (id, email, username, password_hash, created_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (id) DO UPDATE
                SET email = EXCLUDED.email,
                    username = COALESCE(EXCLUDED.username, users.username),
                    password_hash = EXCLUDED.password_hash",
        )
        .bind(id)
        .bind(&email)
        .bind(&username)
        .bind(&password_hash)
        .bind(created_at)
        .execute(&mut *tx)
        .await?;
        if existed.is_some() {
            done.updated += 1;
        } else {
            done.new += 1;
        }

        // Its grants become the API's.
        sqlx::query("DELETE FROM user_roles WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM group_members WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        for (_, role, until, granted_by, granted_at) in roles
            .iter()
            .filter(|r| r.0 == id && known_roles.contains(&r.1))
        {
            sqlx::query(
                "INSERT INTO user_roles (user_id, role, until, granted_by, granted_at)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(id)
            .bind(role)
            .bind(until)
            .bind(granted_by)
            .bind(granted_at)
            .execute(&mut *tx)
            .await?;
        }
        for (_, group, granted_by, granted_at) in groups
            .iter()
            .filter(|g| g.0 == id && known_groups.contains(&g.1))
        {
            sqlx::query(
                "INSERT INTO group_members (user_id, group_name, granted_by, granted_at)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(id)
            .bind(group)
            .bind(granted_by)
            .bind(granted_at)
            .execute(&mut *tx)
            .await?;
        }
        for (_, customer, subscription, status, period_end, cancel, updated_at) in
            subscriptions.iter().filter(|s| s.0 == id)
        {
            sqlx::query(
                "INSERT INTO subscriptions
                     (user_id, stripe_customer_id, stripe_subscription_id, status,
                      current_period_end, cancel_at_period_end, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (user_id) DO UPDATE
                    SET stripe_customer_id = EXCLUDED.stripe_customer_id,
                        stripe_subscription_id = EXCLUDED.stripe_subscription_id,
                        status = EXCLUDED.status,
                        current_period_end = EXCLUDED.current_period_end,
                        cancel_at_period_end = EXCLUDED.cancel_at_period_end,
                        updated_at = EXCLUDED.updated_at",
            )
            .bind(id)
            .bind(customer)
            .bind(subscription)
            .bind(status)
            .bind(period_end)
            .bind(cancel)
            .bind(updated_at)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    Ok(done)
}

/// `uz-iam import-api URL...`, and what to print.
pub async fn run(store: &Store, sources: &[&str]) -> Result<String> {
    let mut out = String::new();
    for url in sources {
        let source = PgPoolOptions::new()
            .max_connections(2)
            .connect(url)
            .await
            .with_context(|| format!("connecting to the API's database {}", redact(url)))?;
        let done = import(store, &source).await;
        source.close().await;
        let done = done?;
        out += &format!(
            "{}: {} new, {} brought up to date, {} without an email left behind\n",
            redact(url),
            done.new,
            done.updated,
            done.no_email
        );
        for conflict in &done.conflicts {
            out += &format!(
                "  {conflict}: an identity here has its email or username already; left alone\n"
            );
        }
    }
    Ok(out)
}

/// `url` without its password, to print.
fn redact(url: &str) -> String {
    match (url.split_once("://"), url.rsplit_once('@')) {
        (Some((scheme, _)), Some((_, host))) => format!("{scheme}://…@{host}"),
        _ => url.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_stay_out_of_what_is_printed() {
        assert_eq!(
            redact("postgres://console:s3cret@localhost:5432/api"),
            "postgres://…@localhost:5432/api"
        );
        assert_eq!(redact("postgres:///api"), "postgres:///api");
    }
}
