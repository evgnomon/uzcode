// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! /servers: the caller's cloud servers, in our own type terminology
//! ("{series}-{city}", e.g. "x1-fsn"), and the provider catalog behind it.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Timelike, Utc};
use futures::future::try_join_all;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::providers::{known_provider, provider_error};
use super::task_out;
use crate::App;
use crate::db::Partition;
use crate::error::{AppError, AppResult};
use crate::extract::{Client, JsonBody};
use crate::models::{
    CloudServer, CloudServerCreateIn, ProviderResourceListOut, ProviderResourceOut, ServerCreateIn,
    ServerListOut, ServerOut, ServerSyncOut, ServerTypeListOut, ServerTypeOut, TaskOut,
    normalize_server_status,
};
use crate::providers::{Provider, ProviderError};
use crate::routes::access::Api;
use crate::server_tasks::{
    CREATE_SERVER, CreateRequested, DELETE_SERVER, DeletePayload, REQUESTED,
};
use crate::store::{NewServer, ServerRow};
use crate::tasks::{advance_briefly, create_task};

pub fn routes(api: Api) -> Api {
    api.post("/servers", "servers.create", create_server)
        .get("/servers", "servers.list", list_servers)
        .get("/servers/types", "servers.list", list_server_types)
        .get("/servers/catalog", "servers.list", list_catalog)
        // The catalog is every user's: writing it isn't a member's.
        .post("/servers/sync", "catalog.sync", sync_servers)
        .get("/servers/{server_id}", "servers.list", get_server)
        .delete("/servers/{server_id}", "servers.delete", delete_server)
}

/// An OpenSSH ed25519 public key whose private half is thrown away.
fn throwaway_ssh_key() -> String {
    use base64::Engine;
    let key = ed25519_dalek::SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let mut wire = Vec::new();
    for part in [&b"ssh-ed25519"[..], key.verifying_key().as_bytes()] {
        wire.extend_from_slice(&(part.len() as u32).to_be_bytes());
        wire.extend_from_slice(part);
    }
    format!(
        "ssh-ed25519 {} uzcode-host",
        base64::engine::general_purpose::STANDARD.encode(wire)
    )
}

/// `datetime.isoformat()` of a UTC timestamp: microseconds only when
/// non-zero, and an explicit "+00:00" offset.
fn isoformat(value: DateTime<Utc>) -> String {
    let format = if value.nanosecond() / 1000 == 0 {
        "%Y-%m-%dT%H:%M:%S+00:00"
    } else {
        "%Y-%m-%dT%H:%M:%S%.6f+00:00"
    };
    value.format(format).to_string()
}

pub(crate) fn server_out(server: ServerRow) -> ServerOut {
    ServerOut {
        id: server.id.to_string(),
        provider: server.provider,
        name: server.name,
        r#type: server.r#type,
        status: normalize_server_status(&server.status),
        closing: server.status == "deleting",
        public_ip4: server.public_ip4,
        public_ip6: server.public_ip6,
        created: isoformat(server.created_at),
    }
}

/// Split "{series}-{city}" and look up the series' provider + provider
/// server type, and the city's provider location code (via the fixed mapping
/// POST /servers/sync builds). Both the series and the city must already be
/// known (via a prior /servers/types or /servers/sync call) — neither is
/// accepted unresolved, so e.g. a provider's own raw region slug like 'nyc3'
/// is rejected in favor of our own city code 'nyc'.
async fn resolve_type(app: &App, server_type: &str) -> AppResult<(Provider, String, String)> {
    let Some((series, city)) = server_type
        .split_once('-')
        .filter(|(_, city)| !city.is_empty())
    else {
        return Err(AppError::bad_request(format!(
            "Invalid server type '{server_type}', expected '<series>-<city>' e.g. 'x1-fsn'"
        )));
    };
    let mapping = app
        .store
        .get_server_type_mapping(series)
        .await?
        .ok_or_else(|| AppError::bad_request(format!("Unknown server type series '{series}'")))?;
    let location = app
        .store
        .get_location_mapping(city, &mapping.provider)
        .await?
        .ok_or_else(|| {
            AppError::bad_request(format!(
                "City '{city}' is not available for series '{series}'"
            ))
        })?;
    let provider = known_provider(&mapping.provider)?;
    Ok((provider, mapping.provider_server_type, location))
}

async fn credentials_of(
    app: &App,
    partition: &Partition,
    user_id: &Uuid,
    provider: Provider,
) -> AppResult<Value> {
    app.decrypted_credentials(partition, user_id, provider.name())
        .await?
        .ok_or_else(|| {
            AppError::from(anyhow::anyhow!(
                "{} credentials disappeared while in use",
                provider.name()
            ))
        })
}

/// The providers the caller has credentials for.
async fn configured_providers(
    app: &App,
    client: &crate::store::ApiKeyRecord,
) -> AppResult<Vec<Provider>> {
    Ok(app
        .store
        .list_configured_providers(&client.partition, &client.user_id)
        .await?
        .iter()
        .filter_map(|name| Provider::parse(name).ok())
        .collect())
}

/// Start the create_server task. Provisioning a server is a provider-side
/// workflow that can take a while, and the server's fixed attributes (IP
/// addresses, final status) aren't known until the provider finishes — so no
/// `servers` row exists until then either. This only schedules the workflow;
/// poll GET /tasks/{task_id} until it 404s (meaning it finished), then
/// GET /servers to find the new server.
async fn create_server(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    JsonBody(payload): JsonBody<ServerCreateIn>,
) -> AppResult<(StatusCode, Json<TaskOut>)> {
    let (provider, provider_server_type, location) = resolve_type(&app, &payload.r#type).await?;
    let cluster = super::hosts::cluster_asked(payload.cluster.as_deref())?;
    if payload.host && !super::hosts::is_host_name(&payload.name) {
        return Err(AppError::invalid(
            &["body", "name"],
            "A host's name is up to 63 lowercase letters, digits and dashes, \
             not starting or ending with a dash.",
        ));
    }
    let name = provider.name();
    if app
        .decrypted_credentials(&client.partition, &client.user_id, name)
        .await?
        .is_none()
    {
        return Err(AppError::bad_request(format!(
            "No {name} credentials configured, set some via PUT /providers/{name}/credentials"
        )));
    }

    // A host's first boot installs uzcoded with a token of its own; the
    // create step tells the token which server it went on.
    let enrollment = match payload.host {
        true => Some(super::hosts::enroll(&app, &client.user_id, cluster).await?),
        false => None,
    };
    let user_data = enrollment
        .as_ref()
        .map(|token| super::hosts::host_user_data(&app.settings.public_url, token, &payload.name));
    // UpCloud makes no server you can't log in to with a key; a host is
    // run from the console, so one nobody holds does.
    let ssh_public_key = payload.ssh_public_key.or_else(|| {
        (payload.host && provider == Provider::UpCloud && payload.ssh_keys.is_empty())
            .then(throwaway_ssh_key)
    });
    let requested = CreateRequested {
        provider: name.to_string(),
        r#type: payload.r#type,
        enrollment,
        spec: CloudServerCreateIn {
            provider: name.to_string(),
            name: payload.name,
            server_type: provider_server_type,
            image: payload.image,
            location: Some(location),
            ssh_keys: payload.ssh_keys,
            ssh_public_key,
            ssh_key_name: payload.ssh_key_name,
            user_data,
            ..CloudServerCreateIn::default()
        },
    };
    let task = create_task(
        &app,
        &client.user_id,
        CREATE_SERVER,
        REQUESTED,
        json!([]),
        serde_json::to_value(requested).map_err(anyhow::Error::from)?,
    )
    .await?;
    let advanced = advance_briefly(&app, task.clone()).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(task_out(advanced.unwrap_or(task))),
    ))
}

async fn list_servers(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
) -> AppResult<Json<ServerListOut>> {
    let servers = app
        .store
        .list_servers(&client.partition, &client.user_id)
        .await?;
    Ok(Json(ServerListOut {
        servers: servers.into_iter().map(server_out).collect(),
    }))
}

fn series_sort_key(series: &str) -> (String, u64) {
    let mut chars = series.chars();
    let head: String = chars.next().into_iter().collect();
    let rest = chars.as_str();
    let number = if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
        rest.parse().unwrap_or(u64::MAX)
    } else {
        0
    };
    (head, number)
}

fn number(value: &Value, key: &str) -> f64 {
    value.get(key).and_then(Value::as_f64).unwrap_or_default()
}

fn cities(value: &Value) -> Vec<String> {
    value
        .get("cities")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|city| city.as_str().map(str::to_string))
        .collect()
}

fn text_field(value: &Value, key: &str) -> String {
    value
        .get(key)
        .map(crate::providers::text)
        .unwrap_or_default()
}

/// Every server type available across the caller's configured providers,
/// keyed by our own series (e.g. "x1", "y2" — no city, since specs don't
/// vary by city) with cpu, memory, main-disk specs, and the city codes it's
/// available in. Also mints a stable series for any provider type not seen
/// before, and records any newly-seen cities against it, so it can be passed
/// to POST /servers afterwards.
async fn list_server_types(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
) -> AppResult<Json<ServerTypeListOut>> {
    let providers = configured_providers(&app, &client).await?;
    let fetches = providers.iter().map(|&provider| {
        let app = &app;
        let client = &client;
        async move {
            let credentials =
                credentials_of(app, &client.partition, &client.user_id, provider).await?;
            let raw = provider
                .list_server_types(&credentials)
                .await
                .map_err(provider_error)?;
            AppResult::Ok((provider, raw))
        }
    });

    let mut types = Vec::new();
    for (provider, raw_types) in try_join_all(fetches).await? {
        for raw in raw_types {
            let series = app
                .store
                .get_or_create_series_for_provider_type(
                    provider.name(),
                    &text_field(&raw, "provider_server_type"),
                    &cities(&raw),
                )
                .await?;
            // The mapping keeps every city the type was ever made in; offer
            // the ones the provider makes it in now, so a city it gave up
            // doesn't fail when the server is made.
            let now = cities(&raw);
            let cities: Vec<String> = app
                .store
                .get_server_type_cities(&series)
                .await?
                .into_iter()
                .filter(|city| now.contains(city))
                .collect();
            if cities.is_empty() {
                continue;
            }
            types.push(ServerTypeOut {
                r#type: series,
                provider: provider.name().to_string(),
                architecture: raw
                    .get("architecture")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                cpu: number(&raw, "cpu") as i64,
                memory_gb: number(&raw, "memory_gb"),
                disk_gb: number(&raw, "disk_gb"),
                cities,
            });
        }
    }
    types.sort_by_key(|server_type| series_sort_key(&server_type.r#type));
    Ok(Json(ServerTypeListOut { types }))
}

#[derive(Deserialize)]
struct CatalogQuery {
    provider: Option<String>,
    kind: Option<String>,
}

/// The provider catalog data mirrored by the most recent POST /servers/sync
/// — locations, server types, and OS images, optionally filtered by
/// `provider` ("hetzner"/"upcloud") and/or `kind`
/// ("location"/"server_type"/"image").
async fn list_catalog(
    State(app): State<Arc<App>>,
    _: Client,
    Query(query): Query<CatalogQuery>,
) -> AppResult<Json<ProviderResourceListOut>> {
    let resources = app
        .store
        .list_provider_resources(query.provider.as_deref(), query.kind.as_deref())
        .await?;
    Ok(Json(ProviderResourceListOut {
        resources: resources
            .into_iter()
            .map(|resource| ProviderResourceOut {
                provider: resource.provider,
                kind: resource.kind,
                code: resource.code,
                data: resource.data.0,
            })
            .collect(),
    }))
}

async fn get_server(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path(server_id): Path<String>,
) -> AppResult<Json<ServerOut>> {
    app.store
        .get_server(&client.partition, &client.user_id, &server_id)
        .await?
        .map(|server| Json(server_out(server)))
        .ok_or_else(|| AppError::not_found("Server not found"))
}

/// Start the delete_server task. Deleting a server is a provider-side
/// workflow that can take a while, so this only schedules it — poll
/// GET /tasks/{task_id} (or GET /servers/{server_id}, which disappears once
/// the task completes) to see it finish.
async fn delete_server(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path(server_id): Path<String>,
) -> AppResult<(StatusCode, Json<TaskOut>)> {
    let server = app
        .store
        .get_server(&client.partition, &client.user_id, &server_id)
        .await?
        .ok_or_else(|| AppError::not_found("Server not found"))?;
    if app
        .decrypted_credentials(&client.partition, &client.user_id, &server.provider)
        .await?
        .is_none()
    {
        return Err(AppError::bad_request(format!(
            "No {} credentials configured",
            server.provider
        )));
    }

    app.store
        .set_server_status(&client.partition, &client.user_id, &server_id, "deleting")
        .await?;
    let payload = DeletePayload {
        provider: server.provider,
        provider_server_id: server.provider_server_id,
    };
    let task = create_task(
        &app,
        &client.user_id,
        DELETE_SERVER,
        REQUESTED,
        json!([{"type": "server", "id": server_id}]),
        serde_json::to_value(payload).map_err(anyhow::Error::from)?,
    )
    .await?;
    let advanced = advance_briefly(&app, task.clone()).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(task_out(advanced.unwrap_or(task))),
    ))
}

/// Mirror everything needed to fill out a create-server spec for one
/// provider into our db: every location, server type, and OS image it offers
/// (raw, as provider_resources rows), plus the fixed series/city mappings our
/// own type strings are built from.
async fn sync_catalog(app: &App, provider: Provider, credentials: &Value) -> Result<(), SyncError> {
    let (locations, server_types, images) = tokio::try_join!(
        provider.list_locations(credentials),
        provider.list_server_types(credentials),
        provider.list_images(credentials),
    )?;
    let name = provider.name();
    for location in &locations {
        let code = text_field(location, "code");
        app.store
            .upsert_provider_resource(name, "location", &code, location)
            .await?;
        app.store
            .set_location_mapping(&code, name, &text_field(location, "provider_location_code"))
            .await?;
    }
    for server_type in &server_types {
        let provider_server_type = text_field(server_type, "provider_server_type");
        app.store
            .upsert_provider_resource(name, "server_type", &provider_server_type, server_type)
            .await?;
        app.store
            .get_or_create_series_for_provider_type(
                name,
                &provider_server_type,
                &cities(server_type),
            )
            .await?;
    }
    for image in &images {
        app.store
            .upsert_provider_resource(name, "image", &text_field(image, "code"), image)
            .await?;
    }
    Ok(())
}

enum SyncError {
    Provider(ProviderError),
    Other(anyhow::Error),
}

impl From<ProviderError> for SyncError {
    fn from(err: ProviderError) -> Self {
        Self::Provider(err)
    }
}

impl From<anyhow::Error> for SyncError {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(err)
    }
}

impl From<SyncError> for AppError {
    fn from(err: SyncError) -> Self {
        match err {
            SyncError::Provider(err) => provider_error(err),
            SyncError::Other(err) => err.into(),
        }
    }
}

/// Fetch every server already provisioned with the caller's configured
/// provider credentials and make sure each one is reflected in our database,
/// matched by the provider's own server id. Also mirrors each provider's
/// full catalog (locations, server types, OS images) into our db, and fixes
/// the series/city mappings our own type strings use — see
/// GET /servers/catalog to inspect what was stored.
async fn sync_servers(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
) -> AppResult<Json<ServerSyncOut>> {
    let providers = configured_providers(&app, &client).await?;
    let fetches = providers.iter().map(|&provider| {
        let app = &app;
        let client = &client;
        async move {
            let credentials =
                credentials_of(app, &client.partition, &client.user_id, provider).await?;
            let servers = provider
                .list_servers(&credentials)
                .await
                .map_err(provider_error)?;
            sync_catalog(app, provider, &credentials).await?;
            AppResult::Ok(servers)
        }
    });

    let (mut added, mut updated) = (0, 0);
    let mut synced = Vec::new();
    for servers in try_join_all(fetches).await? {
        for server in servers {
            let CloudServer {
                provider,
                id,
                name,
                status,
                server_type,
                city: location,
                public_ip4,
                public_ip6,
                ..
            } = server;
            let series = app
                .store
                .get_or_create_series_for_provider_type(&provider, &server_type, &[])
                .await?;
            app.store
                .set_location_mapping(&location, &provider, &location)
                .await?;
            let (row, created) = app
                .store
                .upsert_server_by_provider_id(
                    &client.partition,
                    &client.user_id,
                    NewServer {
                        provider: &provider,
                        provider_server_id: &id,
                        r#type: &format!("{series}-{location}"),
                        name: &name,
                        status: &status,
                        public_ip4: public_ip4.as_deref(),
                        public_ip6: public_ip6.as_deref(),
                    },
                )
                .await?;
            if created {
                added += 1;
            } else {
                updated += 1;
            }
            synced.push(server_out(row));
        }
    }
    Ok(Json(ServerSyncOut {
        added,
        updated,
        servers: synced,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn isoformat_matches_python() {
        let whole = Utc.with_ymd_and_hms(2026, 8, 10, 12, 0, 5).unwrap();
        assert_eq!(isoformat(whole), "2026-08-10T12:00:05+00:00");
        let fractional = whole + chrono::Duration::microseconds(1234);
        assert_eq!(isoformat(fractional), "2026-08-10T12:00:05.001234+00:00");
    }

    #[test]
    fn a_throwaway_key_is_an_openssh_ed25519_key() {
        use base64::Engine;
        let key = throwaway_ssh_key();
        let parts: Vec<&str> = key.split(' ').collect();
        assert_eq!(parts[0], "ssh-ed25519");
        let wire = base64::engine::general_purpose::STANDARD
            .decode(parts[1])
            .unwrap();
        assert_eq!(wire.len(), 4 + 11 + 4 + 32);
        assert_eq!(&wire[4..15], b"ssh-ed25519");
        assert_ne!(throwaway_ssh_key(), key);
    }

    #[test]
    fn series_sort_numerically_within_a_prefix() {
        let mut series = vec!["y2", "x10", "x2", "x1", "y1"];
        series.sort_by_key(|s| series_sort_key(s));
        assert_eq!(series, vec!["x1", "x2", "x10", "y1", "y2"]);
    }
}
