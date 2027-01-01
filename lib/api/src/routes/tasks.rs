// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! /tasks: the caller's in-flight background workflows.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;

use super::task_out;
use crate::App;
use crate::error::{AppError, AppResult};
use crate::extract::Client;
use crate::models::{TaskListOut, TaskOut};
use crate::routes::access::Api;

pub fn routes(api: Api) -> Api {
    api.get("/tasks", "tasks.list", list_tasks)
        .get("/tasks/{task_id}", "tasks.list", get_task)
        .delete("/tasks/{task_id}", "tasks.cancel", cancel_task)
}

/// The caller's in-flight background tasks (e.g. the create_server /
/// delete_server workflows started by POST/DELETE /servers) that haven't
/// finished yet — a task disappears once done.
async fn list_tasks(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
) -> AppResult<Json<TaskListOut>> {
    let tasks = app
        .store
        .list_environment_tasks(&client.environment)
        .await?;
    Ok(Json(TaskListOut {
        tasks: tasks.into_iter().map(task_out).collect(),
    }))
}

async fn get_task(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path(task_id): Path<String>,
) -> AppResult<Json<TaskOut>> {
    // By id alone a task addresses nothing — `tasks` is partitioned on the
    // assignee — so this goes through the environment's `user_tasks` index,
    // which is both what says where the row is and what proves it is in it.
    app.store
        .get_environment_task(&client.environment, &task_id)
        .await?
        .map(|task| Json(task_out(task)))
        .ok_or_else(|| AppError::not_found("Task not found"))
}

/// Stop making a server the provider keeps turning down: a create_server
/// task that hasn't made its server yet.
async fn cancel_task(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path(task_id): Path<String>,
) -> AppResult<StatusCode> {
    let task = app
        .store
        .get_environment_task(&client.environment, &task_id)
        .await?
        .ok_or_else(|| AppError::not_found("Task not found"))?;
    if !crate::tasks::cancel_create(&app, &task).await? {
        return Err(AppError::new(
            StatusCode::CONFLICT,
            "The server is being made right now; close it once it shows up.",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}
