// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! IAM's database: one Postgres, every table on it, brought up to date by
//! the migrations in `lib/iam/migrations` on each start.

use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

/// The migrations, built into the binary.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// How long a browser stays logged in.
pub const SESSION_DAYS: i64 = 30;

/// SHA-256 of `value`, in hex: what's kept of a token.
pub fn hash(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

/// 32 random bytes, base64url: a token.
pub fn token_urlsafe() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Who a user is, as the tokens and pages say it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Who {
    pub id: Uuid,
    pub email: String,
    pub username: Option<String>,
}

#[derive(Clone)]
pub struct Store {
    pub pool: PgPool,
}

impl Store {
    pub async fn connect(url: &str) -> Result<Store> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(Duration::from_secs(10))
            .connect(url)
            .await
            .context("connecting to IAM's database")?;
        Ok(Store { pool })
    }

    /// Apply the migrations it hasn't had yet.
    pub async fn migrate(&self) -> Result<()> {
        MIGRATOR
            .run(&self.pool)
            .await
            .context("migrating IAM's database")
    }

    /// A new session for `user_id`; the token goes into the cookie.
    pub async fn issue_session(&self, user_id: &Uuid) -> Result<String> {
        let token = token_urlsafe();
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(hash(&token))
        .bind(user_id)
        .bind(now)
        .bind(now + chrono::Duration::days(SESSION_DAYS))
        .execute(&self.pool)
        .await?;
        Ok(token)
    }

    /// Who the live session `token` is for, and when it last had a passkey
    /// touched.
    pub async fn session(&self, token: &str) -> Result<Option<(Who, Option<DateTime<Utc>>)>> {
        type Row = (Uuid, String, Option<String>, Option<DateTime<Utc>>);
        let row: Option<Row> = sqlx::query_as(
            "SELECT u.id, u.email, u.username, s.touched_at
               FROM sessions s JOIN users u ON u.id = s.user_id
              WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > $2",
        )
        .bind(hash(token))
        .bind(Utc::now())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(id, email, username, touched)| {
            (
                Who {
                    id,
                    email,
                    username,
                },
                touched,
            )
        }))
    }

    /// The session `token` had a passkey touched at `at`.
    pub async fn touch_session(&self, token: &str, at: DateTime<Utc>) -> Result<()> {
        sqlx::query("UPDATE sessions SET touched_at = $2 WHERE token_hash = $1")
            .bind(hash(token))
            .bind(at)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Log the session `token` out.
    pub async fn end_session(&self, token: &str) -> Result<()> {
        sqlx::query(
            "UPDATE sessions SET revoked_at = $2 WHERE token_hash = $1 AND revoked_at IS NULL",
        )
        .bind(hash(token))
        .bind(Utc::now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Who goes by `username`, if anyone does.
    pub async fn who_named(&self, username: &str) -> Result<Option<Who>> {
        Ok(
            sqlx::query_as("SELECT id, email, username FROM users WHERE username = $1")
                .bind(username)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Who `user_id` is, if there's such a user.
    pub async fn who(&self, user_id: &Uuid) -> Result<Option<Who>> {
        Ok(
            sqlx::query_as("SELECT id, email, username FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// The trial: [`iam::MEMBER`] for [`iam::TRIAL_DAYS`] from the
    /// identity's sign-up, unless it holds the role in any way already.
    /// So it's once per identity, however late it first comes to a site
    /// that gives it: logging in again never gives more than those days.
    /// Whether it was given.
    pub async fn start_trial(&self, user_id: &Uuid) -> Result<bool> {
        let made: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT created_at FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?;
        match made {
            Some(made) => iam::start_trial(&self.pool, user_id, made).await,
            None => Ok(false),
        }
    }

    /// What `user_id` may do now (lib/iam).
    pub async fn permissions(&self, user_id: &Uuid) -> Result<iam::Permissions> {
        iam::permissions(&self.pool, user_id).await
    }

    /// When the sessions and codes of the past go: now and then, on a log in.
    /// Takes sign up's solved `challenge` (#202); false when it was taken
    /// before, here or on another instance.
    pub async fn spend_challenge(&self, challenge: &str, expires: DateTime<Utc>) -> Result<bool> {
        let done = sqlx::query(
            "INSERT INTO spent_challenges (challenge, expires_at) VALUES ($1, $2)
             ON CONFLICT (challenge) DO NOTHING",
        )
        .bind(challenge)
        .bind(expires)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    pub async fn sweep(&self, now: DateTime<Utc>) -> Result<()> {
        for table in [
            "sessions",
            "oauth_codes",
            "refresh_tokens",
            "email_codes",
            "login_steps",
            "authenticator_setups",
            "passkey_challenges",
            "spent_challenges",
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE expires_at < $1"
            )))
            .bind(now - chrono::Duration::days(1))
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }
}
