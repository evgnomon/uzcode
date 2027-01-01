// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! /environments: the ones you have a grant in, to pick the one a call is
//! about (ADR-0008). What's in one is under `/environments/{environment}/`,
//! which [`super::access`] adds for every route over an environment's things.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;

use crate::App;
use crate::error::AppResult;
use crate::extract::Client;
use crate::models::{EnvironmentListOut, EnvironmentOut};
use crate::routes::access::{Api, Need};

pub fn routes(api: Api) -> Api {
    api.get("/environments", Need::SignedIn, list)
}

/// Yours, by name. An API key is for one, so it sees that one alone.
async fn list(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
) -> AppResult<Json<EnvironmentListOut>> {
    let granted = app.store.environments_of(&client.user_id).await?;
    Ok(Json(EnvironmentListOut {
        environments: granted
            .into_iter()
            .filter(|e| client.only_in.is_none_or(|only| only == e.id))
            .map(|e| EnvironmentOut {
                id: e.id.to_string(),
                name: e.name,
                roles: e.roles,
            })
            .collect(),
    }))
}
