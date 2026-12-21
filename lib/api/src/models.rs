// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Request and response bodies of the JSON API.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::AppError;

// Raw provider/internal server states that count as "up" — everything else
// (off, new, archive, deleting, migrating, rebuilding, unknown, ...) is
// "paused". Hetzner and UpCloud use disjoint vocabularies, so this maps
// both into the two states our API ever exposes.
const UP_STATUSES: &[&str] = &["running", "active", "started", "starting", "initializing"];

pub fn normalize_server_status(raw: &str) -> &'static str {
    if UP_STATUSES.contains(&raw.to_lowercase().as_str()) {
        "up"
    } else {
        "paused"
    }
}

pub const PHONE_FORMAT_ERROR: &str = "Phone number must be in E.164-like format, e.g. +14155552671";

/// Strip spaces and dashes and require `+?[1-9]\d{7,14}`; the result always
/// carries the leading "+".
pub fn normalize_phone(value: &str) -> Result<String, &'static str> {
    let value: String = value
        .trim()
        .chars()
        .filter(|c| *c != ' ' && *c != '-')
        .collect();
    let digits = value.strip_prefix('+').unwrap_or(&value);
    let valid = (8..=15).contains(&digits.len())
        && digits.chars().all(|c| c.is_ascii_digit())
        && !digits.starts_with('0');
    if !valid {
        return Err(PHONE_FORMAT_ERROR);
    }
    Ok(format!("+{digits}"))
}

fn phone_field(phone: &str) -> Result<String, AppError> {
    normalize_phone(phone)
        .map_err(|msg| AppError::invalid(&["body", "phone"], format!("Value error, {msg}")))
}

#[derive(Deserialize)]
pub struct OtpRequestIn {
    pub phone: String,
}

impl OtpRequestIn {
    pub fn validated(self) -> Result<Self, AppError> {
        Ok(Self {
            phone: phone_field(&self.phone)?,
        })
    }
}

#[derive(Serialize)]
pub struct OtpRequestOut {
    pub phone: String,
    pub expires_in: i64,
    pub resend_after: i64,
    pub debug_code: Option<String>,
}

#[derive(Deserialize)]
pub struct OtpVerifyIn {
    pub phone: String,
    pub code: String,
}

impl OtpVerifyIn {
    pub fn validated(self) -> Result<Self, AppError> {
        let code = self.code.trim().to_string();
        if code.is_empty() || !code.chars().all(|c| c.is_ascii_digit()) {
            return Err(AppError::invalid(
                &["body", "code"],
                "Value error, Code must be numeric",
            ));
        }
        Ok(Self {
            phone: phone_field(&self.phone)?,
            code,
        })
    }
}

#[derive(Serialize)]
pub struct AuthTokenOut {
    pub api_key: String,
    pub phone: String,
}

#[derive(Serialize)]
pub struct MeOut {
    pub phone: Option<String>,
    pub email: Option<String>,
    pub username: Option<String>,
    pub created_at: f64,
}

#[derive(Deserialize, Default)]
pub struct ApiKeyCreateIn {
    #[serde(default)]
    pub label: String,
}

#[derive(Serialize)]
pub struct ApiKeyCreateOut {
    pub id: String,
    pub api_key: String,
    pub label: String,
    pub created_at: f64,
}

#[derive(Serialize)]
pub struct ApiKeyOut {
    pub id: String,
    pub label: String,
    pub created_at: f64,
    pub last_used_at: Option<f64>,
}

#[derive(Serialize)]
pub struct ApiKeyListOut {
    pub api_keys: Vec<ApiKeyOut>,
}

/// What a new host is to run, for `POST /hosts/enrollments`; an empty
/// body asks for nothing but the host.
#[derive(Deserialize, Default)]
pub struct HostEnrollmentIn {
    /// `single`: the host runs a single-node Kubernetes cluster of its
    /// own, so workspaces can be made on it (#145). Left out (or `none`),
    /// it only calls home.
    #[serde(default)]
    pub cluster: Option<String>,
}

#[derive(Serialize)]
pub struct HostEnrollmentOut {
    pub token: String,
    pub expires_at: f64,
}

#[derive(Deserialize)]
pub struct HostRegisterIn {
    pub token: String,
    pub name: String,
    pub machine_id: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub os: String,
}

#[derive(Serialize)]
pub struct HostRegisterOut {
    pub id: String,
    pub secret: String,
    pub heartbeat_seconds: u64,
    /// The kube settings (uzcoded's `/etc/uz/kube.toml`) of the cluster
    /// the enrollment asked for, which the daemon puts in place when the
    /// host has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kube: Option<Value>,
}

/// How one daemon module did, as the host reports it.
#[derive(Serialize, Deserialize)]
pub struct HostModuleStatus {
    pub name: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Deserialize)]
pub struct HeartbeatIn {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub uptime_seconds: Option<i64>,
    #[serde(default)]
    pub modules: Vec<HostModuleStatus>,
    /// The workspaces of the cluster, from a controller; left out by a
    /// host that isn't one, or a daemon too old to say.
    #[serde(default)]
    pub workspaces: Option<Vec<WorkspaceIn>>,
    /// The uid of the cluster's kube-system namespace.
    #[serde(default)]
    pub cluster_id: Option<String>,
}

/// One workspace, as a controller reports it.
#[derive(Serialize, Deserialize, Clone)]
pub struct WorkspaceIn {
    pub name: String,
    /// running, starting or stopped.
    #[serde(default)]
    pub state: String,
    /// Who you are in there.
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub image: String,
}

#[derive(Serialize)]
pub struct WorkspaceOut {
    pub name: String,
    pub state: String,
    pub user: String,
    pub image: String,
    /// The host that reports it, where its shells go through.
    pub host_id: String,
    pub host_name: String,
    pub cluster_id: String,
    /// The host is heard from.
    pub online: bool,
    /// Its relay socket is open: a shell can be had.
    pub connected: bool,
    pub last_seen_at: f64,
}

#[derive(Serialize)]
pub struct WorkspaceListOut {
    pub workspaces: Vec<WorkspaceOut>,
    /// Your clusters, each with the controller a new workspace is made on.
    pub clusters: Vec<WorkspaceClusterOut>,
    /// Your bastions, which take admin shells.
    pub bastions: Vec<BastionOut>,
}

/// A host that takes admin shells (`POST /hosts/{host}/shell`).
#[derive(Serialize)]
pub struct BastionOut {
    pub host_id: String,
    pub host_name: String,
    pub online: bool,
    /// Its relay socket is open: a shell can be had.
    pub connected: bool,
    pub last_seen_at: f64,
}

#[derive(Serialize)]
pub struct WorkspaceClusterOut {
    pub cluster_id: String,
    /// The controller that makes a workspace on it.
    pub host_id: String,
    pub host_name: String,
    pub online: bool,
    /// Its relay socket is open: a workspace can be made.
    pub connected: bool,
    pub last_seen_at: f64,
}

#[derive(Serialize)]
pub struct ShellTicketOut {
    /// Good once, for a minute: `GET /workspaces/shell?ticket=...`.
    pub ticket: String,
    pub expires_at: f64,
}

#[derive(Serialize)]
pub struct HeartbeatOut {
    pub id: String,
    pub heartbeat_seconds: u64,
    /// The host's kube settings again, as at registering, so a host that
    /// lost them gets them back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kube: Option<Value>,
}

#[derive(Serialize)]
pub struct HostOut {
    pub id: String,
    pub name: String,
    pub version: String,
    pub arch: String,
    pub os: String,
    pub modules: Value,
    /// It takes an admin shell from here just now: a bastion, connected.
    pub shell: bool,
    pub uptime_seconds: Option<i64>,
    pub last_ip: Option<String>,
    pub online: bool,
    /// Online, with a module that hit an error on its last heartbeat.
    pub failing: bool,
    pub last_seen_at: f64,
    pub created_at: f64,
    /// The cloud server it is, when it was made as one from the console:
    /// closing it deletes the server.
    pub server: Option<ServerOut>,
    /// The cluster it was enrolled to run (`single`), if any.
    pub cluster: Option<String>,
}

#[derive(Serialize)]
pub struct HostCountsOut {
    pub all: i64,
    pub online: i64,
    pub offline: i64,
    pub failing: i64,
}

#[derive(Serialize)]
pub struct HostListOut {
    pub hosts: Vec<HostOut>,
    /// How many hosts match the search and the state, over all pages.
    pub total: i64,
    /// How many match the search in each state.
    pub counts: HostCountsOut,
    pub limit: i64,
    pub offset: i64,
    /// Servers made to be hosts that haven't called home yet.
    pub coming: Vec<ServerOut>,
}

#[derive(Serialize)]
pub struct ModelOptionsOut {
    pub fields: Vec<Value>,
}

#[derive(Serialize)]
pub struct ModelStatusOut {
    pub running: bool,
    pub config: Option<Map<String, Value>>,
    pub state: Option<Value>,
}

/// Raw shape returned by a provider client (internal use only — never
/// exposed directly over the public API, which speaks our own server
/// IDs/types instead).
pub use cloud::Server as CloudServer;

/// Provider-facing create spec (internal use only). It is stored in the
/// `create_server` task payload, so its shape is part of the task format.
pub use cloud::ServerSpec as CloudServerCreateIn;

#[derive(Deserialize)]
pub struct ServerCreateIn {
    // Our own type terminology, e.g. "x1-fsn" or "u1-hel" — series (x1, x2,
    // x4, x8 for Hetzner; u1, u2, ... for UpCloud) plus our own city code.
    pub name: String,
    #[serde(rename = "type")]
    pub r#type: String,
    #[serde(default = "default_image")]
    pub image: String,
    #[serde(default)]
    pub ssh_keys: Vec<String>,
    /// OpenSSH public key, used only if the provider account has no key
    /// named `ssh_key_name` (or a copy of this one) yet.
    #[serde(default)]
    pub ssh_public_key: Option<String>,
    /// Name of the provider account key to install, e.g. "id_ed25519" (the
    /// default).
    #[serde(default)]
    pub ssh_key_name: Option<String>,
    /// Make it a host: its first boot installs uzcoded, which registers
    /// it with a one-time enrollment token (as GET /hosts/install does).
    #[serde(default)]
    pub host: bool,
    /// For a host: the cluster it runs, as `POST /hosts/enrollments`
    /// takes it (`single`).
    #[serde(default)]
    pub cluster: Option<String>,
}

fn default_image() -> String {
    "debian-13".to_string()
}

#[derive(Serialize)]
pub struct ServerOut {
    pub id: String,
    pub provider: String,
    pub name: String,
    #[serde(rename = "type")]
    pub r#type: String,
    pub status: &'static str,
    /// Being deleted: DELETE /servers/{id} started and the provider hasn't
    /// finished.
    pub closing: bool,
    pub public_ip4: Option<String>,
    pub public_ip6: Option<String>,
    pub created: String,
}

#[derive(Serialize)]
pub struct ServerListOut {
    pub servers: Vec<ServerOut>,
}

#[derive(Serialize)]
pub struct ServerTypeOut {
    // Our own series identifier, e.g. "x1" or "y2" (no city — specs don't
    // vary by city, only by series).
    #[serde(rename = "type")]
    pub r#type: String,
    pub provider: String,
    /// `x86` or `arm`, when the provider says.
    pub architecture: Option<String>,
    pub cpu: i64,
    pub memory_gb: f64,
    pub disk_gb: f64,
    // Our own city codes this series is available in, e.g. ["fsn", "ash"] —
    // combine one with `type` (as "{type}-{city}") to build a value valid
    // for POST /servers' `type` field.
    pub cities: Vec<String>,
}

#[derive(Serialize)]
pub struct ServerTypeListOut {
    pub types: Vec<ServerTypeOut>,
}

#[derive(Serialize)]
pub struct ServerSyncOut {
    pub added: usize,
    pub updated: usize,
    pub servers: Vec<ServerOut>,
}

#[derive(Serialize)]
pub struct ProviderResourceOut {
    pub provider: String,
    pub kind: String,
    pub code: String,
    pub data: Value,
}

#[derive(Serialize)]
pub struct ProviderResourceListOut {
    pub resources: Vec<ProviderResourceOut>,
}

#[derive(Serialize)]
pub struct TaskOut {
    pub id: String,
    pub kind: String,
    // Node name of the API instance carrying this task to completion — and
    // where the task row lives, since `tasks` is partitioned on it.
    pub assignee: String,
    pub state: String,
    pub resources: Value,
    pub error: Option<String>,
    pub created_at: f64,
    pub updated_at: f64,
}

#[derive(Serialize)]
pub struct TaskListOut {
    pub tasks: Vec<TaskOut>,
}

#[derive(Deserialize)]
pub struct ProviderCredentialsIn {
    // Shape is provider-specific, e.g. {"apiKey": "..."} for Hetzner and
    // UpCloud.
    pub credentials: Map<String, Value>,
}

impl ProviderCredentialsIn {
    pub fn validated(self) -> Result<Self, AppError> {
        if self.credentials.is_empty() {
            return Err(AppError::invalid(
                &["body", "credentials"],
                "Value error, credentials must not be empty",
            ));
        }
        Ok(self)
    }
}

#[derive(Serialize)]
pub struct ProviderCredentialsStatusOut {
    pub provider: String,
    pub configured: bool,
}

#[derive(Serialize)]
pub struct ProviderCredentialsListOut {
    pub providers: Vec<ProviderCredentialsStatusOut>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phones_normalize_like_before() {
        assert_eq!(normalize_phone(" 1 415-555-2671 ").unwrap(), "+14155552671");
        assert_eq!(normalize_phone("+14155552671").unwrap(), "+14155552671");
        assert!(normalize_phone("+0123456789").is_err());
        assert!(normalize_phone("1234567").is_err());
        assert!(normalize_phone("1234567890123456").is_err());
        assert!(normalize_phone("++14155552671").is_err());
        assert!(normalize_phone("+1415abc2671").is_err());
    }

    #[test]
    fn statuses_collapse_to_up_or_paused() {
        assert_eq!(normalize_server_status("Running"), "up");
        assert_eq!(normalize_server_status("active"), "up");
        assert_eq!(normalize_server_status("off"), "paused");
    }
}
