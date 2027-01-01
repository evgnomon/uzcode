// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The MCP tool surface: every uz-agent-api endpoint the bot exposes, plus
//! the local `deploy/compose.yml` lifecycle.

use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::{Json, Parameters};
use rmcp::model::{Implementation, ServerCapabilities, ServerConfig};
use rmcp::{ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::client::{ApiResult, Client};
use crate::compose;
use crate::config::Settings;
use crate::ssh;

#[derive(Debug, Deserialize, JsonSchema, Default)]
pub struct ApiKeyArgs {
    /// Api key to authenticate with. Falls back to UZCODE_MCP_API_KEY.
    #[serde(default)]
    pub api_key: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateApiKeyArgs {
    /// What the key is for, e.g. "laptop" or "ci".
    #[serde(default)]
    pub label: String,
    /// What the key may do, by permission name, e.g. ["hosts.enroll"] for
    /// `uz daemon register`. Each has to be one the caller has; at use the
    /// key never does more than its owner still has.
    pub permissions: Vec<String>,
    /// When the key runs out, as RFC 3339 (e.g. "2027-01-31T00:00:00Z");
    /// left out, it doesn't.
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RevokeApiKeyArgs {
    /// Id of the api key to revoke, as listed by list_api_keys.
    pub key_id: String,
    #[serde(default)]
    pub api_key: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetProviderCredentialsArgs {
    /// Cloud provider: "hetzner" or "upcloud".
    pub provider: String,
    /// Credentials object whose shape depends on the provider.
    pub credentials: Value,
    #[serde(default)]
    pub api_key: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProviderArgs {
    /// Cloud provider: "hetzner" or "upcloud".
    pub provider: String,
    #[serde(default)]
    pub api_key: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ServerIdArgs {
    /// The uzcode agent server id.
    pub server_id: String,
    #[serde(default)]
    pub api_key: Option<String>,
}

/// Debian 13 unless the user asks for something else.
fn default_image() -> String {
    "debian-13".to_string()
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateServerArgs {
    /// Name for the new server.
    pub name: String,
    /// uzcode agent's own series-city type string, e.g. "x1-fsn1" or "y1-nyc3".
    #[serde(rename = "type")]
    pub server_type: String,
    /// OS image slug. Defaults to "debian-13"; prefer it unless the user
    /// asks for another OS.
    #[serde(default = "default_image")]
    pub image: String,
    /// Ids or names of ssh keys to install on the server.
    #[serde(default)]
    pub ssh_keys: Option<Vec<String>>,
    /// Host alias from the user's ssh config to jump through (ProxyJump),
    /// e.g. "shadow". Only set this when the user asks for a bastion.
    #[serde(default)]
    pub bastion: Option<String>,
    /// User to log in as in the written ssh config entry (default "root").
    #[serde(default)]
    pub ssh_user: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SshConfigArgs {
    /// The uzcode agent server id.
    pub server_id: String,
    /// Host alias from the user's ssh config to jump through (ProxyJump),
    /// e.g. "shadow". Only set this when the user asks for a bastion.
    #[serde(default)]
    pub bastion: Option<String>,
    /// User to log in as (default "root").
    #[serde(default)]
    pub ssh_user: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TaskIdArgs {
    /// Id of the background task.
    pub task_id: String,
    #[serde(default)]
    pub api_key: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CatalogArgs {
    /// Only entries from this provider ("hetzner"/"upcloud").
    #[serde(default)]
    pub provider: Option<String>,
    /// Only entries of this kind ("location"/"server_type"/"image").
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
}

/// An API answer, or the `{"error", "status_code"}` shape every tool reports
/// instead of failing the call outright.
fn answer(result: ApiResult<Value>) -> Json<Value> {
    Json(match result {
        Ok(value) => value,
        Err(error) => error.to_value(),
    })
}

/// The same, for endpoints that answer with no body: a fixed status line.
fn acknowledge(result: ApiResult<()>, status: &str) -> Json<Value> {
    Json(match result {
        Ok(()) => json!({"status": status}),
        Err(error) => error.to_value(),
    })
}

fn status_with(status: &str, fields: Map<String, Value>) -> Value {
    let mut map = Map::new();
    map.insert("status".to_string(), json!(status));
    map.extend(fields);
    Value::Object(map)
}

#[derive(Clone)]
pub struct UzcodeServer {
    settings: Arc<Settings>,
    client: Client,
    tool_router: ToolRouter<Self>,
}

#[tool_router(router = tool_router)]
impl UzcodeServer {
    pub fn new(settings: Arc<Settings>) -> crate::error::Result<Self> {
        Ok(Self {
            client: Client::new(settings.clone())?,
            settings,
            tool_router: Self::tool_router(),
        })
    }

    /// Get the account (email, username) tied to a uzcode agent api_key. Falls back to the configured UZCODE_MCP_API_KEY.
    #[tool]
    async fn me(&self, args: Parameters<ApiKeyArgs>) -> Json<Value> {
        answer(self.client.me(args.0.api_key).await)
    }

    /// Revoke a uzcode agent api_key, logging that client out.
    #[tool]
    async fn logout(&self, args: Parameters<ApiKeyArgs>) -> Json<Value> {
        acknowledge(self.client.logout(args.0.api_key).await, "logged out")
    }

    /// Generate a new uzcode agent API key for the caller's account, authenticated
    /// with an existing api_key (or the configured UZCODE_MCP_API_KEY). Use
    /// `label` to note what the key is for (e.g. "laptop", "ci"), and
    /// `permissions` for what it may do (e.g. ["hosts.enroll"]).
    #[tool]
    async fn create_api_key(&self, args: Parameters<CreateApiKeyArgs>) -> Json<Value> {
        let args = args.0;
        answer(
            self.client
                .create_api_key(
                    &args.label,
                    &args.permissions,
                    args.expires_at.as_deref(),
                    args.api_key,
                )
                .await,
        )
    }

    /// List the caller's uzcode agent API keys (id, label, timestamps — never the
    /// key value itself, which is only shown once at creation).
    #[tool]
    async fn list_api_keys(&self, args: Parameters<ApiKeyArgs>) -> Json<Value> {
        answer(self.client.list_api_keys(args.0.api_key).await)
    }

    /// Revoke one of the caller's uzcode agent API keys by id.
    #[tool]
    async fn revoke_api_key(&self, args: Parameters<RevokeApiKeyArgs>) -> Json<Value> {
        let args = args.0;
        acknowledge(
            self.client.revoke_api_key(&args.key_id, args.api_key).await,
            "revoked",
        )
    }

    /// Check whether uzcode agent is reachable. Reports every configured endpoint
    /// (the Caddy load balancers requests are spread over round-robin), not
    /// just the one the next request would land on, so a single dead load
    /// balancer shows up instead of being silently failed over. Each reachable
    /// entry names the API node that answered it.
    #[tool]
    async fn health(&self) -> Json<Value> {
        let endpoints = self.client.health_all().await;
        let reachable = endpoints
            .iter()
            .filter(|entry| entry.get("reachable") == Some(&Value::Bool(true)))
            .count();
        Json(json!({
            "status": if reachable > 0 { "ok" } else { "unreachable" },
            "reachable": reachable,
            "endpoints": endpoints,
        }))
    }

    /// Store the caller's credentials for a cloud provider, encrypted at
    /// rest, so servers of that provider's type series can be created/synced.
    /// `credentials` is a JSON object whose shape depends on `provider`:
    /// - "hetzner": {"apiKey": "<hetzner cloud api token>"}
    /// - "upcloud": {"apiKey": "<upcloud api token>"}
    /// Other providers may require different fields (e.g. clientId/
    /// clientSecret) — check that provider's docs. Falls back to the
    /// configured UZCODE_MCP_API_KEY.
    #[tool]
    async fn set_provider_credentials(
        &self,
        args: Parameters<SetProviderCredentialsArgs>,
    ) -> Json<Value> {
        let args = args.0;
        answer(
            self.client
                .set_provider_credentials(&args.provider, args.credentials, args.api_key)
                .await,
        )
    }

    /// Check whether the caller has credentials configured for one cloud
    /// provider ("hetzner" or "upcloud"). Falls back to the configured
    /// UZCODE_MCP_API_KEY.
    #[tool]
    async fn provider_credentials_status(&self, args: Parameters<ProviderArgs>) -> Json<Value> {
        let args = args.0;
        answer(
            self.client
                .provider_credentials_status(&args.provider, args.api_key)
                .await,
        )
    }

    /// Remove the caller's stored credentials for a cloud provider
    /// ("hetzner" or "upcloud"). Falls back to the configured
    /// UZCODE_MCP_API_KEY.
    #[tool]
    async fn delete_provider_credentials(&self, args: Parameters<ProviderArgs>) -> Json<Value> {
        let args = args.0;
        acknowledge(
            self.client
                .delete_provider_credentials(&args.provider, args.api_key)
                .await,
            "deleted",
        )
    }

    /// List every supported cloud provider ("hetzner", "upcloud") and
    /// whether the caller has credentials configured for it. Falls back to the
    /// configured UZCODE_MCP_API_KEY.
    #[tool]
    async fn list_provider_credentials(&self, args: Parameters<ApiKeyArgs>) -> Json<Value> {
        answer(self.client.list_provider_credentials(args.0.api_key).await)
    }

    /// List the caller's servers, in uzcode agent's own terms — id, name, type
    /// (e.g. "x1-fsn1", "y2-nyc3"), status, public IPs. Which cloud provider
    /// actually hosts a server is an internal detail, not exposed here. Falls
    /// back to the configured UZCODE_MCP_API_KEY.
    #[tool]
    async fn list_servers(&self, args: Parameters<ApiKeyArgs>) -> Json<Value> {
        answer(self.client.list_servers(args.0.api_key).await)
    }

    /// List every server type available across the caller's configured
    /// provider credentials — uzcode agent's own series (e.g. "x1", "y2"; no city,
    /// since specs don't vary by city) with cpu, memory, and main-disk specs.
    /// Calling this also mints a stable series for any provider type not seen
    /// before, so it can be passed to create_server afterwards. Falls
    /// back to the configured UZCODE_MCP_API_KEY.
    #[tool]
    async fn list_server_types(&self, args: Parameters<ApiKeyArgs>) -> Json<Value> {
        answer(self.client.list_server_types(args.0.api_key).await)
    }

    /// Get one of the caller's servers by its uzcode agent server id. Falls back
    /// to the configured UZCODE_MCP_API_KEY.
    #[tool]
    async fn get_server(&self, args: Parameters<ServerIdArgs>) -> Json<Value> {
        let args = args.0;
        answer(self.client.get_server(&args.server_id, args.api_key).await)
    }

    /// Create a new server. `type` is uzcode agent's own series-city type string,
    /// not a cloud-provider type — e.g. "x1"/"x2"/"x4"/"x8" plus a city, such
    /// as "x1-fsn1" or "x8-ash"; or "y1"/"y2"/"y4"/"y8" plus a city, such as
    /// "y1-nyc3". `image` is the OS image slug; it defaults to "debian-13",
    /// so leave it out (or pass "debian-13") unless the user asks for another
    /// OS. Run
    /// sync_servers then list_catalog (kind="location" or
    /// kind="image") to see the caller's actual valid values instead of
    /// guessing. Requires credentials configured for whichever provider that
    /// type maps to, via set_provider_credentials. Provisioning runs as a background
    /// task (the server's IP and final status aren't known until the provider
    /// finishes), so this schedules the task and returns it; poll it with
    /// get_task until it 404s (meaning it finished), then use
    /// list_servers to find the new server. The server gets the provider
    /// account's "id_ed25519" ssh key; if the account has none yet, the local
    /// ~/.ssh/id_ed25519.pub is imported under that name (with
    /// UZCODE_MCP_SSH_PUBLIC_KEY set, that file and its name instead). Once
    /// the server is up, the bot writes ~/.ssh/config.d/<name> (user, the
    /// matching private key, and ProxyJump through `bastion` if given) so `ssh <name>` just works;
    /// the answer's `ssh_config` field says where. Pass `bastion` (e.g.
    /// "shadow") only when the user asks to go through one. Falls back to the
    /// configured UZCODE_MCP_API_KEY.
    #[tool]
    async fn create_server(&self, args: Parameters<CreateServerArgs>) -> Json<Value> {
        let args = args.0;
        let task = match self
            .client
            .create_server(
                &args.name,
                &args.server_type,
                &args.image,
                args.ssh_keys.unwrap_or_default(),
                args.api_key.clone(),
            )
            .await
        {
            Ok(task) => task,
            Err(error) => return Json(error.to_value()),
        };
        let Some(task_id) = task.get("id").and_then(Value::as_str) else {
            return Json(task);
        };
        let path = ssh::config_dir(&self.settings).join(&args.name);
        tokio::spawn(ssh::write_when_ready(
            self.client.clone(),
            self.settings.clone(),
            task_id.to_string(),
            args.name,
            args.ssh_user
                .unwrap_or_else(|| ssh::DEFAULT_USER.to_string()),
            args.bastion,
            args.api_key,
        ));
        let mut task = task;
        if let Value::Object(map) = &mut task {
            map.insert(
                "ssh_config".to_string(),
                json!({
                    "path": path.to_string_lossy(),
                    "note": "written once the server has an IP; call write_ssh_config if it doesn't show up",
                }),
            );
        }
        Json(task)
    }

    /// Write (or rewrite) ~/.ssh/config.d/<name> for one of the caller's
    /// servers: its IP, user (default "root"), the ~/.ssh/id_ed25519 key (or
    /// the private half of UZCODE_MCP_SSH_PUBLIC_KEY), and
    /// ProxyJump through `bastion` (e.g. "shadow") if given — so the user
    /// can `ssh <name>`. create_server already does this on its own; use this
    /// to change the bastion/user, or if that entry never appeared. Files
    /// the bot didn't write itself are never overwritten. Falls back to the
    /// configured UZCODE_MCP_API_KEY.
    #[tool]
    async fn write_ssh_config(&self, args: Parameters<SshConfigArgs>) -> Json<Value> {
        let args = args.0;
        let server = match self.client.get_server(&args.server_id, args.api_key).await {
            Ok(server) => server,
            Err(error) => return Json(error.to_value()),
        };
        let user = args.ssh_user.as_deref().unwrap_or(ssh::DEFAULT_USER);
        let Some(entry) = ssh::entry_for(
            &server,
            user,
            self.settings.ssh_identity_file(),
            args.bastion.as_deref(),
        ) else {
            return Json(json!({"error": "server has no public IP yet"}));
        };
        Json(match ssh::write(&ssh::config_dir(&self.settings), &entry) {
            Ok(path) => json!({
                "status": "written",
                "path": path.to_string_lossy(),
                "entry": entry.render(),
                "ssh": format!("ssh {}", entry.host),
            }),
            Err(error) => json!({"error": error.to_string()}),
        })
    }

    /// Delete a server by its uzcode agent server id. This is irreversible — the
    /// server and its data are destroyed. Deletion runs as a background task
    /// (the provider can take a while to tear the machine down), so this
    /// schedules the task and returns it; poll it with get_task until
    /// its state stops changing and it 404s (meaning it finished and the
    /// server is gone). The server's ~/.ssh/config.d entry is removed too,
    /// if the bot wrote it. Falls back to the configured UZCODE_MCP_API_KEY.
    #[tool]
    async fn delete_server(&self, args: Parameters<ServerIdArgs>) -> Json<Value> {
        let args = args.0;
        let name = self
            .client
            .get_server(&args.server_id, args.api_key.clone())
            .await
            .ok()
            .and_then(|server| server.get("name")?.as_str().map(str::to_string));
        let result = self
            .client
            .delete_server(&args.server_id, args.api_key)
            .await;
        if result.is_ok()
            && let Some(name) = name
            && let Err(error) = ssh::remove(&ssh::config_dir(&self.settings), &name)
        {
            eprintln!("uz-agent-mcp: ssh config for {name}: {error}");
        }
        answer(result)
    }

    /// List the caller's in-flight background tasks (create_server/delete_server
    /// workflows started by create_server/delete_server that
    /// haven't finished yet — a task disappears from this list once it's done,
    /// same as when get_task starts 404ing for it). Falls back to the
    /// configured UZCODE_MCP_API_KEY.
    #[tool]
    async fn list_tasks(&self, args: Parameters<ApiKeyArgs>) -> Json<Value> {
        answer(self.client.list_tasks(args.0.api_key).await)
    }

    /// Get the status of a background task (e.g. one started by
    /// delete_server) by its id. A 404-shaped error response means the
    /// task finished and was cleaned up. Falls back to the configured
    /// UZCODE_MCP_API_KEY.
    #[tool]
    async fn get_task(&self, args: Parameters<TaskIdArgs>) -> Json<Value> {
        let args = args.0;
        answer(self.client.get_task(&args.task_id, args.api_key).await)
    }

    /// Fetch every server already provisioned with the caller's configured
    /// provider credentials and make sure each one is reflected in uzcode agent's
    /// database (matched by the provider's own server id), so newly-created or
    /// externally-created servers show up in list_servers. Also
    /// mirrors each configured provider's full catalog (locations, server
    /// types, OS images) into uzcode agent's database, and fixes the series/city
    /// mappings used by "x1-fsn1"/"y1-nyc3"-style type strings — see
    /// list_catalog to inspect what was stored. Staff only (catalog.sync),
    /// and only from the mesh, on the API's port 8443: anywhere else it
    /// answers 404, and list_catalog shows what staff last synced. Falls
    /// back to the configured UZCODE_MCP_API_KEY.
    #[tool]
    async fn sync_servers(&self, args: Parameters<ApiKeyArgs>) -> Json<Value> {
        answer(self.client.sync_servers(args.0.api_key).await)
    }

    /// List the provider catalog data mirrored by the most recent
    /// sync_servers call — every location, server type, and OS image
    /// each configured provider offers, as raw provider data. Optionally
    /// filter by `provider` ("hetzner"/"upcloud") and/or `kind`
    /// ("location"/"server_type"/"image"). Use this to see valid city codes
    /// (e.g. what to put after the "-" in "x1-fsn1") and valid `image` values
    /// for create_server, instead of guessing at provider naming. Run
    /// sync_servers first if this comes back empty. Falls back to the
    /// configured UZCODE_MCP_API_KEY.
    #[tool]
    async fn list_catalog(&self, args: Parameters<CatalogArgs>) -> Json<Value> {
        let args = args.0;
        answer(
            self.client
                .list_catalog(args.provider, args.kind, args.api_key)
                .await,
        )
    }

    /// Make sure uzcode agent is running on this machine, starting it via
    /// deploy/compose.yml if not. Reuses built images; use `reload` after
    /// code changes.
    #[tool]
    async fn ensure_running(&self) -> Json<Value> {
        Json(match compose::is_running(&self.settings).await {
            Ok(true) => json!({"status": "already running"}),
            Ok(false) => match compose::start(&self.settings).await {
                Ok(output) => status_with("started", output),
                Err(error) => json!({"error": error.to_string()}),
            },
            Err(error) => json!({"error": error.to_string()}),
        })
    }

    /// Stop uzcode agent on this machine by tearing down the deploy/compose.yml stack.
    #[tool]
    async fn stop(&self) -> Json<Value> {
        Json(match compose::stop(&self.settings).await {
            Ok(output) => status_with("stopped", output),
            Err(error) => json!({"error": error.to_string()}),
        })
    }

    /// Reload uzcode agent by rebuilding and recreating the deploy/compose.yml
    /// stack: `compose up -d --build --force-recreate`. Use this after making
    /// code changes (e.g. to lib/api or lib/bot) to pick them up in the
    /// running containers.
    #[tool]
    async fn reload(&self) -> Json<Value> {
        Json(match compose::rebuild(&self.settings).await {
            Ok(output) => status_with("reloaded", output),
            Err(error) => json!({"error": error.to_string()}),
        })
    }

    /// List shell commands to follow logs for each service in deploy/compose.yml (and all of them combined).
    #[tool]
    async fn logs_commands(&self) -> Json<Value> {
        Json(match compose::logs_commands(&self.settings).await {
            Ok(commands) => commands,
            Err(error) => json!({"error": error.to_string()}),
        })
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for UzcodeServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(
            Implementation::new("uzcode agent", env!("UZCODE_VERSION")),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> UzcodeServer {
        UzcodeServer::new(Arc::new(Settings::default())).unwrap()
    }

    #[test]
    fn every_python_tool_is_still_exposed() {
        let server = server();
        let names: Vec<String> = server
            .tool_router
            .list_all()
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect();
        for expected in [
            "me",
            "logout",
            "create_api_key",
            "list_api_keys",
            "revoke_api_key",
            "health",
            "set_provider_credentials",
            "provider_credentials_status",
            "delete_provider_credentials",
            "list_provider_credentials",
            "list_servers",
            "list_server_types",
            "get_server",
            "create_server",
            "write_ssh_config",
            "delete_server",
            "list_tasks",
            "get_task",
            "sync_servers",
            "list_catalog",
            "ensure_running",
            "stop",
            "reload",
            "logs_commands",
        ] {
            assert!(names.contains(&expected.to_string()), "missing {expected}");
        }
        assert_eq!(names.len(), 24);
        // An API key from the console is the only way in.
        assert!(!names.iter().any(|name| name.contains("otp")), "{names:?}");
    }

    #[test]
    fn errors_are_reported_as_a_value_not_a_failed_call() {
        let error = crate::client::ApiError::new(404, "no such task");
        let Json(value) = answer(Err(error));
        assert_eq!(value["status_code"], 404);
        assert_eq!(value["error"], "no such task");
    }
}
