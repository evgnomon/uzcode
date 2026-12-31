// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What IAM holds on an identity, for the identity itself (GDPR, #209,
//! ADR-0004): the account page shows it, `GET /account/export` hands it
//! over as one JSON file, and `POST /account/delete` erases it.
//!
//! Erasing takes the `users` row, and with it (`ON DELETE CASCADE`) its
//! sessions, passkeys, authenticator app, recovery codes, sign-in codes for sites, refresh tokens, grants,
//! group memberships and subscription row; the mailed codes waiting for
//! its address go too. What the law makes us keep stays where it is:
//! Stripe keeps the invoices (the Swedish Bookkeeping Act, seven years),
//! and the audit log keeps that the account was deleted, and when.

use anyhow::Result;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use super::break_glass::Entry;
use super::store::{Store, hash};

/// How fresh a login, or a passkey touch, has to be for erasing the
/// account.
pub const FRESH_MINUTES: i64 = 10;

/// Whether a login or touch at `at` is fresh enough at `now`.
pub fn fresh(at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    at.is_some_and(|at| at <= now && now - at < chrono::Duration::minutes(FRESH_MINUTES))
}

/// The account row itself.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Account {
    pub id: Uuid,
    pub email: String,
    pub username: Option<String>,
    pub created_at: DateTime<Utc>,
    /// Whether it has a password; the password itself is kept only as a
    /// one-way hash, which says nothing and isn't handed out.
    pub has_password: bool,
}

/// A browser's session, without its token (only a hash of that is kept).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Session {
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// When a passkey was last touched in it.
    pub touched_at: Option<DateTime<Utc>>,
    /// The session this request came with.
    #[sqlx(skip)]
    pub current: bool,
    #[serde(skip)]
    pub token_hash: String,
}

/// A site the account is logged in to, that may get new tokens for it.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Authorization {
    pub client_id: String,
    pub scope: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// A passkey, with what's kept of it: its public key and counter.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct PasskeyRecord {
    pub id: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub sign_count: i64,
    #[serde(serialize_with = "base64")]
    pub public_key: Vec<u8>,
}

fn base64<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&STANDARD.encode(bytes))
}

/// A mailed code still waiting to be typed in (its code is kept only as a
/// hash).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct PendingCode {
    pub purpose: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// A login or reset that waits for the authenticator app's code, or for an
/// app to be set up.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct PendingLogin {
    pub purpose: String,
    pub waits_for: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// The billing record: which Stripe customer and subscription are the
/// account's, as Stripe last told us.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Billing {
    pub stripe_customer_id: String,
    pub stripe_subscription_id: Option<String>,
    pub status: String,
    pub current_period_end: Option<DateTime<Utc>>,
    pub cancel_at_period_end: bool,
    pub updated_at: DateTime<Utc>,
}

impl Store {
    /// The account row of `user_id`.
    pub async fn account_record(&self, user_id: &Uuid) -> Result<Option<Account>> {
        Ok(sqlx::query_as(
            "SELECT id, email, username, created_at, password_hash IS NOT NULL AS has_password
               FROM users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// `user_id`'s sessions, the newest first; `current` marks the one
    /// whose token is `token`.
    pub async fn sessions_of(&self, user_id: &Uuid, token: Option<&str>) -> Result<Vec<Session>> {
        let mut sessions: Vec<Session> = sqlx::query_as(
            "SELECT token_hash, created_at, expires_at, revoked_at, touched_at FROM sessions
              WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        let current = token.map(hash);
        for session in &mut sessions {
            session.current = current.as_deref() == Some(session.token_hash.as_str());
        }
        Ok(sessions)
    }

    /// The sites `user_id` is logged in to, the newest first.
    pub async fn authorizations_of(&self, user_id: &Uuid) -> Result<Vec<Authorization>> {
        Ok(sqlx::query_as(
            "SELECT client_id, scope, created_at, expires_at FROM refresh_tokens
              WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?)
    }

    /// `user_id`'s passkeys with their public keys, the oldest first.
    pub async fn passkey_records(&self, user_id: &Uuid) -> Result<Vec<PasskeyRecord>> {
        Ok(sqlx::query_as(
            "SELECT id, name, created_at, last_used_at, sign_count, public_key FROM passkeys
              WHERE user_id = $1 ORDER BY created_at, id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?)
    }

    /// The mailed codes waiting for `user_id` or `email`.
    pub async fn pending_codes(&self, user_id: &Uuid, email: &str) -> Result<Vec<PendingCode>> {
        Ok(sqlx::query_as(
            "SELECT purpose, created_at, expires_at FROM email_codes
              WHERE user_id = $1 OR email = $2 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .bind(email)
        .fetch_all(&self.pool)
        .await?)
    }

    /// The logins and resets of `user_id` that aren't done.
    pub async fn pending_logins(&self, user_id: &Uuid) -> Result<Vec<PendingLogin>> {
        Ok(sqlx::query_as(
            "SELECT purpose, step AS waits_for, created_at, expires_at FROM login_steps
              WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?)
    }

    /// `user_id`'s billing record, once it has one.
    pub async fn billing_record(&self, user_id: &Uuid) -> Result<Option<Billing>> {
        Ok(sqlx::query_as(
            "SELECT stripe_customer_id, stripe_subscription_id, status, current_period_end,
                    cancel_at_period_end, updated_at
               FROM subscriptions WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Every change staff made on `user_id`'s account on the database
    /// straight (`uz-iam iam ...`), the newest first.
    pub async fn changes_on(&self, user_id: &Uuid) -> Result<Vec<Entry>> {
        Ok(sqlx::query_as(
            "SELECT id, at, who, what, email, user_id, outcome FROM break_glass
              WHERE user_id = $1 ORDER BY at DESC, id DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?)
    }

    /// When the session `token` began.
    pub async fn session_started(&self, token: &str) -> Result<Option<DateTime<Utc>>> {
        Ok(
            sqlx::query_scalar("SELECT created_at FROM sessions WHERE token_hash = $1")
                .bind(hash(token))
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Erase `user_id` and everything that hangs off it, in one
    /// transaction; false when there was no such account.
    pub async fn erase(&self, user_id: &Uuid, email: &str) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM email_codes WHERE user_id = $1 OR email = $2")
            .bind(user_id)
            .bind(email)
            .execute(&mut *tx)
            .await?;
        let gone = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(gone > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_recent_login_is_fresh() {
        let now = Utc::now();
        assert!(fresh(Some(now - chrono::Duration::minutes(2)), now));
        assert!(!fresh(
            Some(now - chrono::Duration::minutes(FRESH_MINUTES)),
            now
        ));
        assert!(!fresh(Some(now + chrono::Duration::minutes(1)), now));
        assert!(!fresh(None, now));
    }
}
