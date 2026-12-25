// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The first owner of a new IAM (ADR-0004, #205). A cluster uzcode.ai
//! bootstraps runs an IAM of its own, and the person who asked for it
//! answers for it: `UZ_IAM_FIRST_OWNER` (the `iam_owner` of the `iam` kube
//! role) names them by email. They sign up on their new IAM like anyone,
//! and as soon as their account is there (at start, and right after their
//! sign up) it's made owner, through the same command as
//! `uz-iam iam grant EMAIL role owner` ([`command::execute`]), so it's in
//! the break-glass trace and the audit log like every way in.
//!
//! With `owner` they get `work-owner` (#220), so the work packages board
//! of a new IAM has someone to approve what drive runs.
//!
//! Only while nobody holds `owner`: once someone does, the setting does
//! nothing, and owners are made by owners through the management API.

use anyhow::Result;

use super::accounts::normalize_email;
use super::command::{self, Command};
use super::store::Store;

/// The role the first owner gets.
pub const ROLE: &str = "owner";

/// Who the trace says made the first owner.
pub fn operator() -> String {
    let mut who = "uz-iam first owner (UZ_IAM_FIRST_OWNER)".to_string();
    if let Some(pod) = command::pod() {
        who += &format!(" in pod {pod}");
    }
    who
}

/// Whether anyone holds `owner` now.
async fn anyone_owns(store: &Store) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_roles
                         WHERE role = $1 AND (until IS NULL OR until > now()))",
    )
    .bind(ROLE)
    .fetch_one(&store.pool)
    .await?)
}

/// Makes `email` owner when nobody is and their account is there; what it
/// did, or `None` when there was nothing to do.
pub async fn make(store: &Store, email: &str, who: &str) -> Result<Option<String>> {
    let email = normalize_email(email);
    if email.is_empty() || anyone_owns(store).await? {
        return Ok(None);
    }
    if store.find_email_user(&email).await?.is_none() {
        return Ok(None);
    }
    let grant = |role: &str| Command::GrantRole {
        email: email.clone(),
        role: role.into(),
        until: None,
    };
    let mut done = command::execute(store, &grant(ROLE), who).await?;
    done += &command::execute(store, &grant(iam::WORK_OWNER), who).await?;
    Ok(Some(done))
}

/// [`make`], for the server: what it did goes to the log, and so does what
/// went wrong, without failing what it was called from.
pub async fn settle(store: &Store, email: Option<&str>) {
    let Some(email) = email else {
        return;
    };
    match make(store, email, &operator()).await {
        Ok(Some(done)) => tracing::info!(%email, "the first owner: {}", done.trim()),
        Ok(None) => {}
        Err(err) => tracing::error!(%email, "couldn't make the first owner: {err:#}"),
    }
}
