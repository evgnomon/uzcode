// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Cloud servers on Hetzner and UpCloud, for the uzcode API (`lib/api`) and
//! the autoscaler (ADR-0002).
//!
//! Everything goes through [`Provider`]. `credentials` is the
//! provider-specific JSON object a user stored: `{"apiKey": "..."}`, or for
//! UpCloud's API user `{"username": "...", "password": "..."}`.
//!
//! - Servers: [`Provider::list_servers`], [`Provider::list_servers_labeled`],
//!   [`Provider::create_server`] (with cloud-init `user_data`, image and
//!   labels), [`Provider::set_labels`], [`Provider::power_off`],
//!   [`Provider::power_on`] and [`Provider::delete_server`].
//! - Floating IPs, never Primary IPs: [`Provider::list_floating_ips`],
//!   [`Provider::create_floating_ip`], and [`Provider::assign_floating_ip`]
//!   and [`Provider::unassign_floating_ip`], which move one between running
//!   servers. Nothing here deletes one.
//! - Where things are, for placement: every [`Server`], [`FloatingIp`] and
//!   [`Volume`] carries its `location`; [`Provider::network_zone`] says
//!   where a Floating IP of a location can go, and [`Provider::reaches`]
//!   whether one can go to a server.
//! - Volumes: [`Provider::list_volumes`], [`Provider::delete_volume`] and
//!   [`Provider::volume_prices`]; [`leftover`] tells the ones nothing uses
//!   any more (detached, and no PersistentVolume names them) from the rest.
//! - [`Provider::prices`]: each server type's price per hour.
//! - Catalog: [`Provider::list_server_types`], [`Provider::list_locations`]
//!   and [`Provider::list_images`].
//! - UpCloud's object storage, its buckets, users and keys:
//!   [`object_storage`].
//!
//! A location is the provider's own code: Hetzner's `fsn1`, UpCloud's
//! `fi-hel2`. [`Server::city`] is the shorter city code the uzcode API
//! speaks (`fsn`, `hel`).
//!
//! Errors tell a provider out of capacity in a location
//! ([`ProviderError::is_out_of_capacity`]) from everything else, so a caller
//! can try the next location or provider.
//!
//! Label keys and values: keep them to letters, digits, `-` and `_` (like
//! `uzcode-group`), which both providers take. Hetzner allows more (a
//! `prefix/` and dots), UpCloud doesn't.
//!
//! The crate brings no TLS provider: the binary installs one
//! (`rustls_graviola::default_provider().install_default()`).

mod hetzner;
pub mod leftover;
pub mod object_storage;
mod upcloud;

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Duration;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Every provider name, sorted.
pub const PROVIDERS: &[&str] = &["hetzner", "upcloud"];

/// Labels of a server, Floating IP or volume.
pub type Labels = BTreeMap<String, String>;

#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("{provider} API request failed ({status}): {detail}")]
    Api {
        provider: &'static str,
        status: u16,
        /// The provider's error code (`resource_unavailable`,
        /// `SERVER_NOT_FOUND`, ...), when the body had one.
        code: Option<String>,
        detail: String,
    },
    #[error("{provider} is out of capacity: {detail}")]
    OutOfCapacity {
        provider: &'static str,
        detail: String,
    },
    #[error("{provider} API request failed: {detail}")]
    Transport {
        provider: &'static str,
        detail: String,
    },
    #[error("{provider} API returned an unexpected response: {detail}")]
    Malformed {
        provider: &'static str,
        detail: String,
    },
    #[error("Invalid credentials for {provider}: {detail}")]
    InvalidCredentials {
        provider: &'static str,
        detail: String,
    },
    #[error("Unknown provider '{0}', expected one of ['hetzner', 'upcloud']")]
    Unknown(String),
}

impl ProviderError {
    /// The provider has no room for this server type in this location
    /// right now: try the next allowed location or provider.
    pub fn is_out_of_capacity(&self) -> bool {
        matches!(self, Self::OutOfCapacity { .. })
    }
}

pub type ProviderResult<T> = Result<T, ProviderError>;

/// A server as a provider reports it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Server {
    pub provider: String,
    pub id: String,
    pub name: String,
    pub status: String,
    pub server_type: String,
    /// The city code the uzcode API speaks: `fsn`, `hel`.
    pub city: String,
    /// The provider's own location: `fsn1`, `fi-hel2`.
    pub location: String,
    pub public_ip4: Option<String>,
    pub public_ip6: Option<String>,
    #[serde(default)]
    pub labels: Labels,
    /// When the provider made it, as it spells it.
    #[serde(default)]
    pub created: Option<String>,
}

/// What to make a server with. It is stored in the uzcode API's
/// `create_server` task payload, so its shape is part of that format.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ServerSpec {
    #[serde(default = "default_provider")]
    pub provider: String,
    pub name: String,
    pub server_type: String,
    pub image: String,
    /// A city code (`fsn`) or the provider's own location (`fsn1`,
    /// `fi-hel2`).
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub ssh_keys: Vec<String>,
    /// OpenSSH public key to import under `ssh_key_name` when the account
    /// has no such key yet. Ignored when one already exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_public_key: Option<String>,
    /// Name of the provider account key to install (and to import
    /// `ssh_public_key` under). Defaults to "id_ed25519".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key_name: Option<String>,
    /// cloud-init user data the server runs on first boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_data: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: Labels,
}

fn default_provider() -> String {
    "hetzner".to_string()
}

/// A Floating IP: an address that moves between running servers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FloatingIp {
    pub provider: String,
    /// What [`Provider::assign_floating_ip`] takes: Hetzner's id, UpCloud's
    /// address.
    pub id: String,
    pub name: String,
    pub ip: String,
    /// `ipv4` or `ipv6`.
    pub family: String,
    /// The id of the server holding it, if any.
    pub server: Option<String>,
    /// Its home location: `fsn1`, `fi-hel2`.
    pub location: String,
    /// Where it can go: Hetzner's network zone (`eu-central`), UpCloud's
    /// zone.
    pub network_zone: String,
    #[serde(default)]
    pub labels: Labels,
}

/// A block storage volume (Hetzner Volume, UpCloud storage), bound to its
/// location and provider.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Volume {
    pub provider: String,
    pub id: String,
    pub name: String,
    pub size_gb: u64,
    pub location: String,
    /// The servers it's attached to.
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub labels: Labels,
    /// When it was made, in RFC 3339; empty when the provider didn't say.
    #[serde(default)]
    pub created: String,
    /// Whether the provider refuses to delete it: Hetzner's delete
    /// protection. UpCloud has none for storages.
    #[serde(default)]
    pub protected: bool,
    /// The provider's state for it: Hetzner's `available` or `creating`,
    /// UpCloud's `online`, `maintenance`, `cloning`, `backuping`, ...
    #[serde(default)]
    pub state: String,
    /// UpCloud's storage tier (`standard`, `maxiops`, `hdd`), which its
    /// price goes by; empty on Hetzner.
    #[serde(default)]
    pub tier: String,
}

impl Volume {
    /// Whether the provider says it's ready to use, not in the middle of
    /// being made, copied or backed up.
    pub fn is_ready(&self) -> bool {
        matches!(self.state.as_str(), "available" | "online")
    }
}

/// What a GB of volume costs a month, without VAT, in the account's
/// currency.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VolumePrices {
    /// `EUR` on Hetzner; empty on UpCloud, whose price list doesn't say.
    pub currency: String,
    /// Per GB and month: under `""` for every location (Hetzner), else
    /// under `<zone>/<tier>` (UpCloud).
    pub per_gb: BTreeMap<String, f64>,
}

impl VolumePrices {
    /// What `volume` costs a month, when its price is known.
    pub fn monthly(&self, volume: &Volume) -> Option<f64> {
        let key = format!("{}/{}", volume.location, volume.tier);
        self.per_gb
            .get(&key)
            .or_else(|| self.per_gb.get(""))
            .map(|gb| gb * volume.size_gb as f64)
    }
}

/// What a server type costs in a location, per hour, without VAT, in the
/// account's currency.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Price {
    pub provider: String,
    pub server_type: String,
    pub location: String,
    pub hourly: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Provider {
    Hetzner,
    UpCloud,
}

impl Provider {
    pub fn parse(name: &str) -> ProviderResult<Self> {
        match name {
            "hetzner" => Ok(Self::Hetzner),
            "upcloud" => Ok(Self::UpCloud),
            other => Err(ProviderError::Unknown(other.to_string())),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Hetzner => "hetzner",
            Self::UpCloud => "upcloud",
        }
    }

    pub fn validate_credentials(self, credentials: &Value) -> ProviderResult<()> {
        auth(self.name(), credentials).map(|_| ())
    }

    /// Where a Floating IP whose home is `location` can go: Hetzner's
    /// network zone (`fsn1`, `nbg1` and `hel1` are all `eu-central`),
    /// UpCloud's zone itself. A location Hetzner adds later is its own
    /// zone until this learns it, which is never wrong, only narrow.
    pub fn network_zone(self, location: &str) -> String {
        match self {
            Self::Hetzner => hetzner::network_zone(location),
            Self::UpCloud => location.to_string(),
        }
    }

    /// The locations a Floating IP of `zone` can go to: Hetzner's
    /// locations in that network zone (`eu-central`: `fsn1`, `hel1`,
    /// `nbg1`), UpCloud's zone itself.
    pub fn zone_locations(self, zone: &str) -> Vec<String> {
        match self {
            Self::Hetzner => hetzner::zone_locations(zone),
            Self::UpCloud => vec![zone.to_string()],
        }
    }

    /// Whether `ip` can be assigned to `server`.
    pub fn reaches(ip: &FloatingIp, server: &Server) -> bool {
        ip.provider == server.provider
            && Provider::parse(&server.provider)
                .is_ok_and(|p| p.network_zone(&server.location) == ip.network_zone)
    }

    pub async fn list_servers(self, credentials: &Value) -> ProviderResult<Vec<Server>> {
        self.list_servers_labeled(credentials, &Labels::new()).await
    }

    /// The servers carrying every one of `labels`.
    pub async fn list_servers_labeled(
        self,
        credentials: &Value,
        labels: &Labels,
    ) -> ProviderResult<Vec<Server>> {
        let servers = match self {
            Self::Hetzner => hetzner::list_servers(credentials, labels).await,
            Self::UpCloud => upcloud::list_servers(credentials, labels).await,
        }?;
        Ok(servers
            .into_iter()
            .filter(|server| labeled(&server.labels, labels))
            .collect())
    }

    pub async fn create_server(
        self,
        credentials: &Value,
        spec: &ServerSpec,
    ) -> ProviderResult<Server> {
        match self {
            Self::Hetzner => hetzner::create_server(credentials, spec).await,
            Self::UpCloud => upcloud::create_server(credentials, spec).await,
        }
    }

    /// Cut a server's power, at once, for fencing a dead node. A server
    /// that is already off or gone is fine.
    pub async fn power_off(self, credentials: &Value, server_id: &str) -> ProviderResult<()> {
        match self {
            Self::Hetzner => hetzner::power_off(credentials, server_id).await,
            Self::UpCloud => upcloud::power_off(credentials, server_id).await,
        }
    }

    /// Start a server that is off. One already running is fine.
    pub async fn power_on(self, credentials: &Value, server_id: &str) -> ProviderResult<()> {
        match self {
            Self::Hetzner => hetzner::power_on(credentials, server_id).await,
            Self::UpCloud => upcloud::power_on(credentials, server_id).await,
        }
    }

    /// Give a server `labels` in place of all it had.
    pub async fn set_labels(
        self,
        credentials: &Value,
        server_id: &str,
        labels: &Labels,
    ) -> ProviderResult<()> {
        match self {
            Self::Hetzner => hetzner::set_labels(credentials, server_id, labels).await,
            Self::UpCloud => upcloud::set_labels(credentials, server_id, labels).await,
        }
    }

    /// Delete a server. A server already gone is fine. UpCloud only deletes
    /// a stopped server, so there this stops it and fails with a 409 until
    /// it's down: call it again.
    pub async fn delete_server(self, credentials: &Value, server_id: &str) -> ProviderResult<()> {
        match self {
            Self::Hetzner => hetzner::delete_server(credentials, server_id).await,
            Self::UpCloud => upcloud::delete_server(credentials, server_id).await,
        }
    }

    pub async fn list_floating_ips(self, credentials: &Value) -> ProviderResult<Vec<FloatingIp>> {
        match self {
            Self::Hetzner => hetzner::list_floating_ips(credentials).await,
            Self::UpCloud => upcloud::list_floating_ips(credentials).await,
        }
    }

    /// Reserve a new IPv4 Floating IP whose home is `location`, on no
    /// server. Nothing here deletes one: once made, it stays on the account
    /// until someone deletes it by hand. UpCloud's floating IPs take no
    /// name or labels, so those are only kept on Hetzner.
    pub async fn create_floating_ip(
        self,
        credentials: &Value,
        location: &str,
        name: &str,
        labels: &Labels,
    ) -> ProviderResult<FloatingIp> {
        match self {
            Self::Hetzner => hetzner::create_floating_ip(credentials, location, name, labels).await,
            Self::UpCloud => upcloud::create_floating_ip(credentials, location).await,
        }
    }

    /// Move a Floating IP to a running server, taking it from the one that
    /// held it. The server still has to set the address up in its OS.
    pub async fn assign_floating_ip(
        self,
        credentials: &Value,
        ip_id: &str,
        server_id: &str,
    ) -> ProviderResult<()> {
        match self {
            Self::Hetzner => hetzner::assign_floating_ip(credentials, ip_id, server_id).await,
            Self::UpCloud => upcloud::assign_floating_ip(credentials, ip_id, server_id).await,
        }
    }

    /// Take a Floating IP off its server, keeping it on the account.
    pub async fn unassign_floating_ip(
        self,
        credentials: &Value,
        ip_id: &str,
    ) -> ProviderResult<()> {
        match self {
            Self::Hetzner => hetzner::unassign_floating_ip(credentials, ip_id).await,
            Self::UpCloud => upcloud::unassign_floating_ip(credentials, ip_id).await,
        }
    }

    pub async fn list_volumes(self, credentials: &Value) -> ProviderResult<Vec<Volume>> {
        match self {
            Self::Hetzner => hetzner::list_volumes(credentials).await,
            Self::UpCloud => upcloud::list_volumes(credentials).await,
        }
    }

    /// Delete a volume that is attached to no server; its data is gone.
    /// One already gone is fine. Both providers refuse one still attached
    /// (and Hetzner one under delete protection). UpCloud keeps the
    /// storage's backups, if it has any.
    pub async fn delete_volume(self, credentials: &Value, volume_id: &str) -> ProviderResult<()> {
        match self {
            Self::Hetzner => hetzner::delete_volume(credentials, volume_id).await,
            Self::UpCloud => upcloud::delete_volume(credentials, volume_id).await,
        }
    }

    /// What volumes cost, per GB and month.
    pub async fn volume_prices(self, credentials: &Value) -> ProviderResult<VolumePrices> {
        match self {
            Self::Hetzner => hetzner::volume_prices(credentials).await,
            Self::UpCloud => upcloud::volume_prices(credentials).await,
        }
    }

    /// Every server type's price per hour in every location it's sold in.
    pub async fn prices(self, credentials: &Value) -> ProviderResult<Vec<Price>> {
        match self {
            Self::Hetzner => hetzner::prices(credentials).await,
            Self::UpCloud => upcloud::prices(credentials).await,
        }
    }

    /// Each object shaped `{"provider_server_type": str, "cpu": int,
    /// "memory_gb": float, "disk_gb": float, "cities": [str]}`.
    pub async fn list_server_types(self, credentials: &Value) -> ProviderResult<Vec<Value>> {
        match self {
            Self::Hetzner => hetzner::list_server_types(credentials).await,
            Self::UpCloud => upcloud::list_server_types(credentials).await,
        }
    }

    /// Each object including at least `{"code": str,
    /// "provider_location_code": str}` plus whatever else the provider
    /// returns for that location.
    pub async fn list_locations(self, credentials: &Value) -> ProviderResult<Vec<Value>> {
        match self {
            Self::Hetzner => hetzner::list_locations(credentials).await,
            Self::UpCloud => upcloud::list_locations(credentials).await,
        }
    }

    /// Each object including at least `{"code": str}` plus whatever else
    /// the provider returns for that image.
    pub async fn list_images(self, credentials: &Value) -> ProviderResult<Vec<Value>> {
        match self {
            Self::Hetzner => hetzner::list_images(credentials).await,
            Self::UpCloud => upcloud::list_images(credentials).await,
        }
    }
}

/// Whether `have` carries every one of `want`.
fn labeled(have: &Labels, want: &Labels) -> bool {
    want.iter().all(|(key, value)| have.get(key) == Some(value))
}

/// Python-style truthiness, which is what the provider payloads' optional
/// flags ("deprecated", "available", ...) have always been read with.
pub(crate) fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

pub(crate) fn require_field(
    provider: &'static str,
    credentials: &Value,
    field: &str,
) -> ProviderResult<String> {
    let value = credentials.get(field);
    if !truthy(value) {
        return Err(ProviderError::InvalidCredentials {
            provider,
            detail: format!("missing '{field}'"),
        });
    }
    Ok(match value {
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
        None => unreachable!("checked above"),
    })
}

/// How to sign a request.
#[derive(Clone)]
pub(crate) enum Auth {
    Bearer(String),
    /// UpCloud's API user, as base64 of `username:password`.
    Basic(String),
}

/// The `Authorization` the credentials give: `apiKey`, or for UpCloud
/// `username` and `password`.
pub(crate) fn auth(provider: &'static str, credentials: &Value) -> ProviderResult<Auth> {
    if provider == "upcloud"
        && !truthy(credentials.get("apiKey"))
        && truthy(credentials.get("username"))
    {
        use base64::Engine;
        let username = require_field(provider, credentials, "username")?;
        let password = require_field(provider, credentials, "password")?;
        return Ok(Auth::Basic(
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}")),
        ));
    }
    require_field(provider, credentials, "apiKey").map(Auth::Bearer)
}

/// A field's value as text: strings as-is, anything else (e.g. numeric ids)
/// in its JSON spelling.
pub fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

pub(crate) fn field<'a>(
    provider: &'static str,
    value: &'a Value,
    key: &str,
) -> ProviderResult<&'a Value> {
    value.get(key).ok_or_else(|| ProviderError::Malformed {
        provider,
        detail: format!("missing '{key}'"),
    })
}

pub(crate) fn items<'a>(
    provider: &'static str,
    body: &'a Value,
    key: &str,
) -> ProviderResult<&'a Vec<Value>> {
    field(provider, body, key)?
        .as_array()
        .ok_or_else(|| ProviderError::Malformed {
            provider,
            detail: format!("'{key}' is not a list"),
        })
}

pub(crate) fn opt_str(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_string)
}

/// Name of the ssh key a provisioned server gets when the request names
/// none: looked up on the provider account first, and imported from the
/// caller's public key only when the account doesn't have it yet.
const DEFAULT_SSH_KEY_NAME: &str = "id_ed25519";

/// The account key name `spec` asks for, or [`DEFAULT_SSH_KEY_NAME`].
pub(crate) fn ssh_key_name(spec: &ServerSpec) -> &str {
    spec.ssh_key_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(DEFAULT_SSH_KEY_NAME)
}

/// "type base64" of an OpenSSH public key, dropping the comment, so the same
/// key compares equal whatever comment it was imported with.
fn key_material(public_key: &str) -> String {
    public_key
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The id of the account key to install: the one called `name`, else one
/// holding the same material as `public_key` (providers refuse a second copy
/// of a key already imported under another name).
pub(crate) fn existing_ssh_key(
    keys: &[Value],
    name: &str,
    public_key: Option<&str>,
) -> Option<Value> {
    let named = keys
        .iter()
        .find(|key| key.get("name").and_then(Value::as_str) == Some(name));
    let same = || {
        let wanted = key_material(public_key?);
        keys.iter().find(|key| {
            key.get("public_key")
                .and_then(Value::as_str)
                .is_some_and(|k| key_material(k) == wanted)
        })
    };
    named.or_else(same).and_then(|key| key.get("id").cloned())
}

/// The key ids to create a server with: the caller's explicit ones plus the
/// resolved named key, if any.
pub(crate) fn ssh_key_ids(spec: &ServerSpec, resolved: Option<Value>) -> Vec<Value> {
    spec.ssh_keys
        .iter()
        .map(|key| Value::String(key.clone()))
        .chain(resolved)
        .collect()
}

/// `{**head, **tail}`: `head`'s keys first, `tail` overriding them.
pub(crate) fn merged(head: Vec<(&str, Value)>, tail: &Value) -> Value {
    let mut map: Map<String, Value> = head.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    if let Some(object) = tail.as_object() {
        for (key, value) in object {
            map.insert(key.clone(), value.clone());
        }
    }
    Value::Object(map)
}

fn client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("HTTP client")
    })
}

/// The provider API's base URL; overridable (e.g. to point tests at a fake)
/// with `UZCODE_AGENT_<PROVIDER>_API_BASE`.
pub(crate) fn api_base(provider: &str, default: &str) -> String {
    std::env::var(format!("UZCODE_AGENT_{}_API_BASE", provider.to_uppercase()))
        .ok()
        .filter(|base| !base.is_empty())
        .unwrap_or_else(|| default.to_string())
}

pub(crate) struct Call<'a> {
    pub provider: &'static str,
    pub auth: &'a Auth,
    pub method: Method,
    pub url: String,
    pub query: &'a [(&'a str, &'a str)],
    pub body: Option<&'a Value>,
    pub expect: &'a [u16],
}

/// The error code in a provider's error body: Hetzner's
/// `{"error": {"code": ...}}`, UpCloud's `{"error": {"error_code": ...}}`.
fn error_code(body: &str) -> Option<String> {
    let body: Value = serde_json::from_str(body).ok()?;
    let error = body.get("error")?;
    error
        .get("code")
        .or_else(|| error.get("error_code"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Whether an error code means "no room here right now": Hetzner's
/// `resource_unavailable` (412) and placement errors, UpCloud's
/// `*_RESOURCES_UNAVAILABLE` (409) and unavailable plans or zones.
fn out_of_capacity(code: &str) -> bool {
    matches!(
        code,
        "resource_unavailable"
            | "placement_error"
            | "no_space_left_in_location"
            | "server_type_unavailable"
    ) || code.ends_with("RESOURCES_UNAVAILABLE")
        || code == "PLAN_UNAVAILABLE"
        || code == "ZONE_UNAVAILABLE"
}

/// Send one request and return the JSON body (`Null` for an empty one), or
/// `Api` (`OutOfCapacity` when the provider says so) when the status is not
/// one of `expect`.
pub(crate) async fn call(call: Call<'_>) -> ProviderResult<Value> {
    let transport = |err: reqwest::Error| ProviderError::Transport {
        provider: call.provider,
        detail: err.to_string(),
    };
    let request = client().request(call.method, &call.url).query(call.query);
    let mut request = match call.auth {
        Auth::Bearer(token) => request.bearer_auth(token),
        Auth::Basic(basic) => request.header("Authorization", format!("Basic {basic}")),
    };
    if let Some(body) = call.body {
        request = request.json(body);
    }
    let response = request.send().await.map_err(transport)?;
    let status = response.status().as_u16();
    let body = response.text().await.map_err(transport)?;
    if !call.expect.contains(&status) {
        let code = error_code(&body);
        if code.as_deref().is_some_and(out_of_capacity) {
            return Err(ProviderError::OutOfCapacity {
                provider: call.provider,
                detail: body,
            });
        }
        return Err(ProviderError::Api {
            provider: call.provider,
            status,
            code,
            detail: body,
        });
    }
    if body.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&body).map_err(|err| ProviderError::Malformed {
        provider: call.provider,
        detail: err.to_string(),
    })
}

/// A 400 for a request the provider would refuse anyway.
pub(crate) fn bad_request(provider: &'static str, detail: String) -> ProviderError {
    ProviderError::Api {
        provider,
        status: 400,
        code: None,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn credentials_need_an_api_key() {
        let hetzner = Provider::parse("hetzner").unwrap();
        assert!(
            hetzner
                .validate_credentials(&json!({"apiKey": "x"}))
                .is_ok()
        );
        let err = hetzner
            .validate_credentials(&json!({"apiKey": ""}))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "Invalid credentials for hetzner: missing 'apiKey'"
        );
        assert_eq!(
            Provider::parse("aws").unwrap_err().to_string(),
            "Unknown provider 'aws', expected one of ['hetzner', 'upcloud']"
        );
    }

    #[test]
    fn upcloud_takes_an_api_user_too() {
        let upcloud = Provider::UpCloud;
        assert!(
            upcloud
                .validate_credentials(&json!({"username": "u", "password": "p"}))
                .is_ok()
        );
        assert!(matches!(
            auth("upcloud", &json!({"username": "u", "password": "p"})).unwrap(),
            Auth::Basic(basic) if basic == "dTpw"
        ));
        let err = upcloud
            .validate_credentials(&json!({"username": "u"}))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "Invalid credentials for upcloud: missing 'password'"
        );
        // Hetzner has no API users.
        assert!(
            Provider::Hetzner
                .validate_credentials(&json!({"username": "u", "password": "p"}))
                .is_err()
        );
    }

    #[test]
    fn ssh_key_prefers_the_named_one_then_matching_material() {
        let keys = vec![
            json!({"id": 1, "name": "laptop", "public_key": "ssh-ed25519 AAAA me@laptop"}),
            json!({"id": 2, "name": "id_ed25519", "public_key": "ssh-ed25519 BBBB"}),
        ];
        assert_eq!(
            existing_ssh_key(&keys, "id_ed25519", Some("ssh-ed25519 AAAA")),
            Some(json!(2))
        );
        assert_eq!(
            existing_ssh_key(&keys[..1], "id_ed25519", Some("ssh-ed25519 AAAA other\n")),
            Some(json!(1))
        );
        assert_eq!(
            existing_ssh_key(&keys[..1], "id_ed25519", Some("ssh-ed25519 CCCC")),
            None
        );
        assert_eq!(existing_ssh_key(&keys[..1], "id_ed25519", None), None);
        assert_eq!(existing_ssh_key(&keys, "work", None), None);
    }

    #[test]
    fn merged_keeps_head_first_and_lets_tail_override() {
        let value = merged(
            vec![("code", json!("fsn")), ("x", json!(1))],
            &json!({"x": 2, "name": "n"}),
        );
        assert_eq!(value.to_string(), r#"{"code":"fsn","x":2,"name":"n"}"#);
    }

    #[test]
    fn capacity_errors_are_told_apart() {
        assert_eq!(
            error_code(r#"{"error":{"code":"resource_unavailable","message":"sold out"}}"#)
                .as_deref(),
            Some("resource_unavailable")
        );
        assert_eq!(
            error_code(r#"{"error":{"error_code":"IP_ADDRESS_RESOURCES_UNAVAILABLE"}}"#).as_deref(),
            Some("IP_ADDRESS_RESOURCES_UNAVAILABLE")
        );
        assert_eq!(error_code("not json"), None);
        assert!(out_of_capacity("resource_unavailable"));
        assert!(out_of_capacity("placement_error"));
        assert!(out_of_capacity("STORAGE_RESOURCES_UNAVAILABLE"));
        assert!(!out_of_capacity("invalid_input"));
        assert!(!out_of_capacity("SERVER_NOT_FOUND"));
    }

    #[test]
    fn labels_select_servers_carrying_all_of_them() {
        let have: Labels = [("a", "1"), ("b", "2")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let want = |pairs: &[(&str, &str)]| -> Labels {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        assert!(labeled(&have, &want(&[])));
        assert!(labeled(&have, &want(&[("a", "1")])));
        assert!(!labeled(&have, &want(&[("a", "1"), ("c", "3")])));
        assert!(!labeled(&have, &want(&[("a", "2")])));
    }

    #[test]
    fn floating_ips_reach_their_network_zone_only() {
        let ip = FloatingIp {
            provider: "hetzner".into(),
            location: "fsn1".into(),
            network_zone: Provider::Hetzner.network_zone("fsn1"),
            ..FloatingIp::default()
        };
        let server = |provider: &str, location: &str| Server {
            provider: provider.into(),
            location: location.into(),
            ..Server::default()
        };
        assert!(Provider::reaches(&ip, &server("hetzner", "hel1")));
        assert!(Provider::reaches(&ip, &server("hetzner", "nbg1")));
        assert!(!Provider::reaches(&ip, &server("hetzner", "ash")));
        assert!(!Provider::reaches(&ip, &server("upcloud", "fsn1")));
        let up = FloatingIp {
            provider: "upcloud".into(),
            location: "fi-hel2".into(),
            network_zone: Provider::UpCloud.network_zone("fi-hel2"),
            ..FloatingIp::default()
        };
        assert!(Provider::reaches(&up, &server("upcloud", "fi-hel2")));
        assert!(!Provider::reaches(&up, &server("upcloud", "fi-hel1")));
    }

    #[test]
    fn specs_keep_the_task_format() {
        // Old task payloads (no user_data, no labels) still read, and a
        // spec without them writes the same shape as before.
        let old = json!({"name": "web", "server_type": "cx23", "image": "debian-13"});
        let spec: ServerSpec = serde_json::from_value(old).unwrap();
        assert_eq!(spec.provider, "hetzner");
        let written = serde_json::to_value(&spec).unwrap();
        assert!(written.get("user_data").is_none());
        assert!(written.get("labels").is_none());
    }
}
