// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The management API: who holds which roles and groups, and why, and
//! giving and taking them. Every route needs `iam.manage`, read at each
//! request, and every change is weighed by [`iam::may_change`] (#206):
//! only an owner (`iam.grant_privileged`) touches `staff` and `owner`, and
//! nobody gives or takes away a role carrying a permission they haven't got. `uz-iam iam ...` does the same on the database straight, which
//! is also the way in before anyone holds it, and the break-glass way
//! (`kubectl exec`).
//!
//! It's ADR-0001's `staff` zone (#185): the edge serves it only to the
//! mesh, on port 8443 of IAM's name through the bastion, and answers 404
//! for it from the internet. Every call is in the audit log ([`audit`]).

use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Caller, JsonBody};
use crate::server::App;
use crate::server::accounts::normalize_email;
use crate::server::error::{AppError, AppResult};
use crate::server::store::Who;

/// What every route here needs.
const MANAGE: &str = "iam.manage";

pub fn routes(app: Arc<App>) -> Router<Arc<App>> {
    Router::new()
        .route("/iam/roles", get(roles))
        .route("/iam/groups", get(groups))
        .route("/iam/users/{email}", get(show))
        .route(
            "/iam/users/{email}/roles/{role}",
            put(grant_role).delete(revoke_role),
        )
        .route(
            "/iam/users/{email}/groups/{group}",
            put(join_group).delete(leave_group),
        )
        .route_layer(middleware::from_fn_with_state(app, audit))
}

/// Puts every call in the audit log, let through or not: who (by the
/// token or session it came with), what, from where (as the edge saw it)
/// and how it went.
async fn audit(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let who = match Caller::find(&app, request.headers()).await {
        Ok(Some(caller)) => caller.0.email,
        Ok(None) => "-".to_string(),
        Err(_) => "?".to_string(),
    };
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let from = iam::forwarded_for(
        request
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok()),
    )
    .map(str::to_string);
    let response = next.run(request).await;
    tracing::info!(
        target: iam::AUDIT,
        who,
        permission = MANAGE,
        method = %method,
        path,
        status = response.status().as_u16(),
        from = from.as_deref().unwrap_or("-"),
        "staff call"
    );
    response
}

/// The account with `email`, or a 404.
async fn account(app: &App, email: &str) -> AppResult<Who> {
    let email = normalize_email(email);
    let user = app.store.find_email_user(&email).await?.ok_or_else(|| {
        AppError::not_found(format!("There's no account with the email {email}."))
    })?;
    app.store
        .who(&user.id)
        .await?
        .ok_or_else(|| AppError::not_found("That account is gone."))
}

/// The 403 unless `caller` may make `change` ([`iam::may_change`]), with
/// what it holds now.
async fn may(app: &App, caller: &Caller, change: iam::Change<'_>) -> AppResult<()> {
    let held = caller.permissions(app).await?;
    let pool = &app.store.pool;
    let (roles, groups) = (iam::roles(pool).await?, iam::groups(pool).await?);
    iam::may_change(&held, &roles, &groups, change)
        .map_err(|refusal| AppError::refused(change, refusal))
}

/// Refuses, with a conflict, a grant that would put `work.run` in the
/// same hands as the people's work powers (`iam::mixes_run`).
async fn apart(app: &App, user_id: &uuid::Uuid, change: iam::Change<'_>) -> AppResult<()> {
    match iam::mixes_run(&app.store.pool, user_id, change).await? {
        Some(why) => Err(AppError::new(StatusCode::CONFLICT, why)),
        None => Ok(()),
    }
}

/// Who a grant made here says gave it.
fn granted_by(caller: &Caller) -> String {
    format!("{} (iam api)", caller.0.email)
}

async fn roles(State(app): State<Arc<App>>, caller: Caller) -> AppResult<Json<Value>> {
    caller.require(&app, MANAGE).await?;
    Ok(Json(json!({"roles": iam::roles(&app.store.pool).await?})))
}

async fn groups(State(app): State<Arc<App>>, caller: Caller) -> AppResult<Json<Value>> {
    caller.require(&app, MANAGE).await?;
    Ok(Json(json!({"groups": iam::groups(&app.store.pool).await?})))
}

/// What an account holds, and why: `iam show`'s answer.
async fn show(
    State(app): State<Arc<App>>,
    caller: Caller,
    Path(email): Path<String>,
) -> AppResult<Json<Value>> {
    caller.require(&app, MANAGE).await?;
    let who = account(&app, &email).await?;
    let grants = iam::grants(&app.store.pool, &who.id).await?;
    let now = Utc::now();
    let membership = grants.membership(now);
    Ok(Json(json!({
        "user": {"id": who.id, "email": who.email, "username": who.username},
        "membership": membership,
        "groups": grants.groups,
        "roles": grants.roles,
        "permissions": grants.permissions(now),
        "break_glass": crate::server::break_glass::of_user(&app.store.pool, &who.id).await?,
    })))
}

#[derive(Deserialize, Default)]
struct GrantIn {
    /// When it ends; without it, when it's taken away.
    until: Option<DateTime<Utc>>,
}

async fn grant_role(
    State(app): State<Arc<App>>,
    caller: Caller,
    Path((email, role)): Path<(String, String)>,
    JsonBody(body): JsonBody<GrantIn>,
) -> AppResult<Json<Value>> {
    caller.require(&app, MANAGE).await?;
    let who = account(&app, &email).await?;
    if !iam::roles(&app.store.pool)
        .await?
        .iter()
        .any(|r| r.name == role)
    {
        return Err(AppError::not_found(format!("There's no role {role:?}.")));
    }
    may(&app, &caller, iam::Change::Role(&role)).await?;
    apart(&app, &who.id, iam::Change::Role(&role)).await?;
    iam::grant_role(
        &app.store.pool,
        &who.id,
        &role,
        body.until,
        &granted_by(&caller),
    )
    .await?;
    tracing::info!(by = %caller.0.email, user = %who.id, role, until = ?body.until, "role given");
    Ok(Json(
        json!({"email": who.email, "role": role, "until": body.until}),
    ))
}

async fn revoke_role(
    State(app): State<Arc<App>>,
    caller: Caller,
    Path((email, role)): Path<(String, String)>,
) -> AppResult<Json<Value>> {
    caller.require(&app, MANAGE).await?;
    let who = account(&app, &email).await?;
    may(&app, &caller, iam::Change::Role(&role)).await?;
    let held = iam::revoke_role(&app.store.pool, &who.id, &role).await?;
    tracing::info!(by = %caller.0.email, user = %who.id, role, held, "role taken away");
    Ok(Json(
        json!({"email": who.email, "role": role, "held": held}),
    ))
}

async fn join_group(
    State(app): State<Arc<App>>,
    caller: Caller,
    Path((email, group)): Path<(String, String)>,
) -> AppResult<Json<Value>> {
    caller.require(&app, MANAGE).await?;
    let who = account(&app, &email).await?;
    if !iam::groups(&app.store.pool)
        .await?
        .iter()
        .any(|g| g.name == group)
    {
        return Err(AppError::not_found(format!("There's no group {group:?}.")));
    }
    may(&app, &caller, iam::Change::Group(&group)).await?;
    apart(&app, &who.id, iam::Change::Group(&group)).await?;
    iam::join_group(&app.store.pool, &who.id, &group, &granted_by(&caller)).await?;
    tracing::info!(by = %caller.0.email, user = %who.id, group, "put in a group");
    Ok(Json(json!({"email": who.email, "group": group})))
}

async fn leave_group(
    State(app): State<Arc<App>>,
    caller: Caller,
    Path((email, group)): Path<(String, String)>,
) -> AppResult<Json<Value>> {
    caller.require(&app, MANAGE).await?;
    let who = account(&app, &email).await?;
    may(&app, &caller, iam::Change::Group(&group)).await?;
    let was = iam::leave_group(&app.store.pool, &who.id, &group).await?;
    tracing::info!(by = %caller.0.email, user = %who.id, group, was, "taken out of a group");
    Ok(Json(
        json!({"email": who.email, "group": group, "was_in": was}),
    ))
}
