// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! UpCloud.
//!
//! UpCloud nests every list one level deeper than Hetzner
//! (`{"servers": {"server": [...]}}`), keeps no ssh keys on the account
//! (they're passed to each server as literal public keys) and refuses to
//! delete a server that is still running. A floating IP is attached to a
//! server's public network interface, by its MAC address, and stays in its
//! zone (https://developers.upcloud.com/1.3/10-ip-addresses/).

use std::collections::{BTreeMap, BTreeSet};

use futures::future::try_join_all;
use reqwest::Method;
use serde_json::{Value, json};

use crate::{
    Auth, Call, FloatingIp, Labels, Price, ProviderError, ProviderResult, Server, ServerSpec,
    Volume, VolumePrices, api_base, auth, bad_request, call, field, merged, opt_str, text,
};

const PROVIDER: &str = "upcloud";
const API_BASE: &str = "https://api.upcloud.com/1.3";

// Disk size for plans that come without storage of their own (the
// CLOUDNATIVE and GPU families report `storage_size: 0`).
const DEFAULT_DISK_GB: u64 = 50;

// UpCloud's zone ids ("fi-hel1", "fi-hel2", "de-fra1") prefix the city with a
// country code and append a datacenter number — the uzcode API's city codes
// keep just the city, picking the highest-numbered (newest) zone as the one
// canonical zone per city.
fn base_city(zone: &str) -> String {
    zone.split_once('-')
        .map_or(zone, |(_, rest)| rest)
        .trim_end_matches(|c: char| c.is_ascii_digit())
        .to_string()
}

/// `{"<outer>": {"<inner>": [...]}}` → the list.
fn nested_items<'a>(body: &'a Value, outer: &str, inner: &str) -> ProviderResult<&'a Vec<Value>> {
    field(PROVIDER, field(PROVIDER, body, outer)?, inner)?
        .as_array()
        .ok_or_else(|| ProviderError::Malformed {
            provider: PROVIDER,
            detail: format!("'{outer}.{inner}' is not a list"),
        })
}

/// `{"labels": {"label": [{"key": k, "value": v}]}}` → the labels.
fn labels(value: &Value) -> Labels {
    value
        .pointer("/labels/label")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|label| {
            Some((
                opt_str(label, "key")?,
                label.get("value").map(text).unwrap_or_default(),
            ))
        })
        .collect()
}

fn label_list(labels: &Labels) -> Value {
    json!({"label": labels
        .iter()
        .map(|(key, value)| json!({"key": key, "value": value}))
        .collect::<Vec<_>>()})
}

fn public_ip(server: &Value, family: &str) -> Option<String> {
    server
        .get("ip_addresses")?
        .get("ip_address")?
        .as_array()?
        .iter()
        .find(|ip| {
            ip.get("access").and_then(Value::as_str) == Some("public")
                && ip.get("family").and_then(Value::as_str) == Some(family)
                && ip.get("floating").and_then(Value::as_str) != Some("yes")
        })
        .and_then(|ip| ip.get("address"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn to_server(server: &Value) -> ProviderResult<Server> {
    let zone = opt_str(server, "zone").unwrap_or_default();
    Ok(Server {
        provider: PROVIDER.to_string(),
        id: text(field(PROVIDER, server, "uuid")?),
        name: text(field(PROVIDER, server, "title")?),
        status: text(field(PROVIDER, server, "state")?),
        server_type: opt_str(server, "plan").unwrap_or_default(),
        city: base_city(&zone),
        location: zone,
        public_ip4: public_ip(server, "IPv4"),
        public_ip6: public_ip(server, "IPv6"),
        labels: labels(server),
        created: server.get("created").filter(|c| !c.is_null()).map(text),
    })
}

/// The MAC of the server's public IPv4 interface, which a floating IP is
/// attached to.
fn public_mac(server: &Value) -> Option<String> {
    server
        .pointer("/networking/interfaces/interface")?
        .as_array()?
        .iter()
        .find(|interface| {
            interface.get("type").and_then(Value::as_str) == Some("public")
                && interface
                    .pointer("/ip_addresses/ip_address")
                    .and_then(Value::as_array)
                    .is_some_and(|ips| {
                        ips.iter()
                            .any(|ip| ip.get("family").and_then(Value::as_str) == Some("IPv4"))
                    })
        })
        .and_then(|interface| opt_str(interface, "mac"))
}

fn is_floating(ip: &Value) -> bool {
    ip.get("floating").and_then(Value::as_str) == Some("yes")
        && ip.get("access").and_then(Value::as_str) == Some("public")
}

fn to_floating_ip(ip: &Value) -> ProviderResult<FloatingIp> {
    let address = text(field(PROVIDER, ip, "address")?);
    let zone = opt_str(ip, "zone").unwrap_or_default();
    Ok(FloatingIp {
        provider: PROVIDER.to_string(),
        id: address.clone(),
        name: address.clone(),
        ip: address,
        family: opt_str(ip, "family").unwrap_or_default().to_lowercase(),
        server: opt_str(ip, "server").filter(|s| !s.is_empty()),
        network_zone: zone.clone(),
        location: zone,
        labels: Labels::new(),
    })
}

fn to_volume(storage: &Value) -> ProviderResult<Volume> {
    Ok(Volume {
        provider: PROVIDER.to_string(),
        id: text(field(PROVIDER, storage, "uuid")?),
        name: opt_str(storage, "title").unwrap_or_default(),
        size_gb: storage
            .get("size")
            .and_then(Value::as_u64)
            .unwrap_or_default(),
        location: opt_str(storage, "zone").unwrap_or_default(),
        servers: storage
            .pointer("/servers/server")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(text)
            .collect(),
        labels: labels(storage),
        created: opt_str(storage, "created").unwrap_or_default(),
        protected: false,
        state: opt_str(storage, "state").unwrap_or_default(),
        tier: opt_str(storage, "tier").unwrap_or_default(),
    })
}

/// UpCloud's price list gives each zone's storage as `storage_<TIER>`, in
/// cents per GB and `amount` hours; a month is billed at most 672 hours.
fn to_volume_prices(prices: &Value) -> ProviderResult<VolumePrices> {
    let mut per_gb = BTreeMap::new();
    for zone in nested_items(prices, "prices", "zone")? {
        let location = text(field(PROVIDER, zone, "name")?);
        for (key, price) in zone.as_object().into_iter().flatten() {
            let Some(tier) = key.strip_prefix("storage_") else {
                continue;
            };
            let amount = price
                .get("amount")
                .and_then(Value::as_f64)
                .filter(|a| *a > 0.0)
                .unwrap_or(1.0);
            let cents = price
                .get("price")
                .and_then(Value::as_f64)
                .unwrap_or_default();
            per_gb.insert(
                format!("{location}/{tier}"),
                cents / amount / 100.0 * HOURS_PER_MONTH,
            );
        }
    }
    Ok(VolumePrices {
        currency: String::new(),
        per_gb,
    })
}

/// The most hours UpCloud bills in a month.
const HOURS_PER_MONTH: f64 = 672.0;

/// UpCloud's price list gives each zone's plans as `server_plan_<NAME>`,
/// in cents of the account's currency per `amount` hours.
fn to_prices(prices: &Value) -> ProviderResult<Vec<Price>> {
    let mut found = Vec::new();
    for zone in nested_items(prices, "prices", "zone")? {
        let location = text(field(PROVIDER, zone, "name")?);
        for (key, price) in zone.as_object().into_iter().flatten() {
            let Some(plan) = key.strip_prefix("server_plan_") else {
                continue;
            };
            let amount = price
                .get("amount")
                .and_then(Value::as_f64)
                .filter(|a| *a > 0.0)
                .unwrap_or(1.0);
            let cents = price
                .get("price")
                .and_then(Value::as_f64)
                .unwrap_or_default();
            found.push(Price {
                provider: PROVIDER.to_string(),
                server_type: plan.to_string(),
                location: location.clone(),
                hourly: cents / amount / 100.0,
            });
        }
    }
    Ok(found)
}

async fn request(
    auth: &Auth,
    method: Method,
    path: &str,
    query: &[(&str, &str)],
    body: Option<&Value>,
    expect: &[u16],
) -> ProviderResult<Value> {
    call(Call {
        provider: PROVIDER,
        auth,
        method,
        url: format!("{}{path}", api_base(PROVIDER, API_BASE)),
        query,
        body,
        expect,
    })
    .await
}

async fn get(auth: &Auth, path: &str) -> ProviderResult<Value> {
    request(auth, Method::GET, path, &[], None, &[200]).await
}

/// A server's details, `None` when it's gone.
async fn server_detail(auth: &Auth, uuid: &str) -> ProviderResult<Option<Value>> {
    let detail = request(
        auth,
        Method::GET,
        &format!("/server/{uuid}"),
        &[],
        None,
        &[200, 404],
    )
    .await?;
    Ok(detail.get("server").cloned())
}

async fn server_details(auth: &Auth, uuid: &str) -> ProviderResult<Server> {
    let detail = get(auth, &format!("/server/{uuid}")).await?;
    to_server(field(PROVIDER, &detail, "server")?)
}

pub async fn list_servers(credentials: &Value, labels: &Labels) -> ProviderResult<Vec<Server>> {
    let auth = auth(PROVIDER, credentials)?;
    // `label=key=value`, once for each: a server has to carry all of them.
    let wanted: Vec<String> = labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let query: Vec<(&str, &str)> = wanted.iter().map(|l| ("label", l.as_str())).collect();
    let body = request(&auth, Method::GET, "/server", &query, None, &[200]).await?;
    // The list leaves out IP addresses, which only a server's own details
    // carry.
    let details = nested_items(&body, "servers", "server")?
        .iter()
        .map(|server| {
            let auth = &auth;
            async move { server_details(auth, &text(field(PROVIDER, server, "uuid")?)).await }
        });
    try_join_all(details).await
}

fn public_zones(body: &Value) -> ProviderResult<Vec<&Value>> {
    Ok(nested_items(body, "zones", "zone")?
        .iter()
        .filter(|zone| zone.get("public").and_then(Value::as_str) != Some("no"))
        .collect())
}

/// One zone per city: the highest-numbered one.
fn zones_by_city(zones: &[&Value]) -> ProviderResult<BTreeMap<String, (String, Value)>> {
    let mut by_city: BTreeMap<String, (String, Value)> = BTreeMap::new();
    for zone in zones {
        let id = text(field(PROVIDER, zone, "id")?);
        let city = base_city(&id);
        match by_city.get(&city) {
            Some((existing, _)) if *existing >= id => {}
            _ => {
                by_city.insert(city, (id, (*zone).clone()));
            }
        }
    }
    Ok(by_city)
}

pub async fn list_locations(credentials: &Value) -> ProviderResult<Vec<Value>> {
    let auth = auth(PROVIDER, credentials)?;
    let body = get(&auth, "/zone").await?;
    Ok(zones_by_city(&public_zones(&body)?)?
        .into_iter()
        .map(|(city, (id, zone))| {
            merged(
                vec![("code", json!(city)), ("provider_location_code", json!(id))],
                &zone,
            )
        })
        .collect())
}

/// The zone to create in: `location` as-is when it's already a zone id
/// ("fi-hel2"), else the city's canonical zone.
async fn zone(auth: &Auth, location: &str) -> ProviderResult<String> {
    if location.contains('-') {
        return Ok(location.to_string());
    }
    let body = get(auth, "/zone").await?;
    zones_by_city(&public_zones(&body)?)?
        .remove(location)
        .map(|(id, _)| id)
        .ok_or_else(|| bad_request(PROVIDER, format!("unknown location '{location}'")))
}

fn disk_gb(plan: &Value) -> u64 {
    plan.get("storage_size")
        .and_then(Value::as_u64)
        .filter(|size| *size > 0)
        .unwrap_or(DEFAULT_DISK_GB)
}

pub async fn list_server_types(credentials: &Value) -> ProviderResult<Vec<Value>> {
    let auth = auth(PROVIDER, credentials)?;
    let (plans, prices) = futures::try_join!(get(&auth, "/plan"), get(&auth, "/price"))?;
    // A plan is offered in a zone when that zone has a price for it.
    let mut cities: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for price in to_prices(&prices)? {
        cities
            .entry(price.server_type)
            .or_default()
            .insert(base_city(&price.location));
    }
    let mut types = Vec::new();
    for plan in nested_items(&plans, "plans", "plan")? {
        // Legacy plans UpCloud still runs but no longer sells.
        if plan.get("current_offering").and_then(Value::as_str) == Some("no") {
            continue;
        }
        let name = text(field(PROVIDER, plan, "name")?);
        let memory_mb = field(PROVIDER, plan, "memory_amount")?
            .as_f64()
            .unwrap_or_default();
        types.push(json!({
            "provider_server_type": name,
            "cpu": field(PROVIDER, plan, "core_number")?,
            "memory_gb": memory_mb / 1024.0,
            "disk_gb": disk_gb(plan),
            "cities": cities.remove(&name).unwrap_or_default(),
        }));
    }
    Ok(types)
}

pub async fn prices(credentials: &Value) -> ProviderResult<Vec<Price>> {
    let auth = auth(PROVIDER, credentials)?;
    to_prices(&get(&auth, "/price").await?)
}

/// The uzcode API's code for an OS template, built from its title the way
/// Hetzner spells its images: "Debian GNU/Linux 13 (Trixie)" → "debian-13",
/// "Ubuntu Server 24.04 LTS (Noble Numbat)" → "ubuntu-24-04". A "(with ...)"
/// suffix is kept, since that's what tells the variants apart.
fn image_code(title: &str) -> String {
    let mut kept = String::new();
    for (i, part) in title.split('(').enumerate() {
        let (inner, outer) = match i {
            0 => ("", part),
            _ => part.split_once(')').unwrap_or((part, "")),
        };
        if inner.trim_start().to_lowercase().starts_with("with ") {
            kept.push_str(inner);
        }
        kept.push(' ');
        kept.push_str(outer);
    }
    kept.to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '/')
        .filter(|word| !matches!(*word, "gnu/linux" | "server" | "lts"))
        .flat_map(|word| word.split('/'))
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

async fn templates(auth: &Auth) -> ProviderResult<Vec<Value>> {
    let body = get(auth, "/storage/template").await?;
    Ok(nested_items(&body, "storages", "storage")?.clone())
}

pub async fn list_images(credentials: &Value) -> ProviderResult<Vec<Value>> {
    let auth = auth(PROVIDER, credentials)?;
    templates(&auth)
        .await?
        .iter()
        .map(|template| {
            let title = text(field(PROVIDER, template, "title")?);
            Ok(merged(vec![("code", json!(image_code(&title)))], template))
        })
        .collect()
}

/// The template uuid for `image`: one of the image codes, a template's
/// title, or a template uuid.
fn template_uuid(templates: &[Value], image: &str) -> Option<String> {
    templates
        .iter()
        .find(|template| {
            let title = template
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default();
            template.get("uuid").and_then(Value::as_str) == Some(image)
                || title == image
                || image_code(title) == image
        })
        .and_then(|template| template.get("uuid"))
        .map(text)
}

pub async fn create_server(credentials: &Value, spec: &ServerSpec) -> ProviderResult<Server> {
    let auth = auth(PROVIDER, credentials)?;
    let Some(location) = spec.location.as_deref().filter(|l| !l.is_empty()) else {
        return Err(bad_request(
            PROVIDER,
            "location (zone) is required".to_string(),
        ));
    };
    // No account key store to look a named key up in: the keys go onto the
    // server as they are.
    let ssh_keys: Vec<&str> = spec
        .ssh_public_key
        .iter()
        .chain(&spec.ssh_keys)
        .map(|key| key.trim())
        .filter(|key| !key.is_empty())
        .collect();
    if ssh_keys.is_empty() {
        return Err(bad_request(
            PROVIDER,
            "an ssh public key is required (ssh_public_key)".to_string(),
        ));
    }
    // A create takes UpCloud several seconds to answer; when the answer is
    // lost (a timeout), the caller runs this step again. Names are unique per
    // account (as Hetzner enforces), so a server already called `spec.name`
    // is this create's own.
    let servers = get(&auth, "/server").await?;
    let existing = nested_items(&servers, "servers", "server")?
        .iter()
        .find(|server| server.get("title").and_then(Value::as_str) == Some(&spec.name));
    if let Some(server) = existing {
        return server_details(&auth, &text(field(PROVIDER, server, "uuid")?)).await;
    }
    let (zone, templates, plans) =
        futures::try_join!(zone(&auth, location), templates(&auth), get(&auth, "/plan"))?;
    let template = template_uuid(&templates, &spec.image)
        .ok_or_else(|| bad_request(PROVIDER, format!("unknown image '{}'", spec.image)))?;
    let plan = nested_items(&plans, "plans", "plan")?
        .iter()
        .find(|plan| plan.get("name").and_then(Value::as_str) == Some(&spec.server_type))
        .ok_or_else(|| bad_request(PROVIDER, format!("unknown plan '{}'", spec.server_type)))?;
    let tier = plan
        .get("storage_tier")
        .and_then(Value::as_str)
        .unwrap_or("maxiops");
    let mut server = json!({
        "zone": zone,
        "title": spec.name,
        "hostname": spec.name,
        "plan": spec.server_type,
        "metadata": "yes",
        "storage_devices": {"storage_device": [{
            "action": "clone",
            "storage": template,
            "title": format!("{}-disk", spec.name),
            "size": disk_gb(plan),
            "tier": tier,
        }]},
        "networking": {"interfaces": {"interface": [
            {"type": "public", "ip_addresses": {"ip_address": [{"family": "IPv4"}]}},
            {"type": "public", "ip_addresses": {"ip_address": [{"family": "IPv6"}]}},
        ]}},
        "login_user": {
            "username": "root",
            "create_password": "no",
            "ssh_keys": {"ssh_key": ssh_keys},
        },
    });
    if let Some(user_data) = spec.user_data.as_deref().filter(|u| !u.is_empty()) {
        server["user_data"] = json!(user_data);
    }
    if !spec.labels.is_empty() {
        server["labels"] = label_list(&spec.labels);
    }
    let body = json!({"server": server});
    let response = request(&auth, Method::POST, "/server", &[], Some(&body), &[202]).await?;
    to_server(field(PROVIDER, &response, "server")?)
}

async fn hard_stop(auth: &Auth, server_id: &str) -> ProviderResult<()> {
    request(
        auth,
        Method::POST,
        &format!("/server/{server_id}/stop"),
        &[],
        Some(&json!({"stop_server": {"stop_type": "hard", "timeout": "60"}})),
        &[200, 202],
    )
    .await
    .map(|_| ())
}

pub async fn power_off(credentials: &Value, server_id: &str) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    let Some(server) = server_detail(&auth, server_id).await? else {
        return Ok(());
    };
    match server.get("state").and_then(Value::as_str) {
        Some("stopped") => Ok(()),
        Some("started") => hard_stop(&auth, server_id).await,
        state => Err(ProviderError::Api {
            provider: PROVIDER,
            status: 409,
            code: None,
            detail: format!("server is {}, try again", state.unwrap_or("in no state")),
        }),
    }
}

pub async fn power_on(credentials: &Value, server_id: &str) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    let server = server_detail(&auth, server_id)
        .await?
        .ok_or_else(|| bad_request(PROVIDER, format!("no server '{server_id}'")))?;
    if server.get("state").and_then(Value::as_str) == Some("started") {
        return Ok(());
    }
    request(
        &auth,
        Method::POST,
        &format!("/server/{server_id}/start"),
        &[],
        Some(&json!({"server": {"start_type": "async"}})),
        &[200, 202],
    )
    .await
    .map(|_| ())
}

pub async fn set_labels(
    credentials: &Value,
    server_id: &str,
    labels: &Labels,
) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    request(
        &auth,
        Method::PUT,
        &format!("/server/{server_id}"),
        &[],
        Some(&json!({"server": {"labels": label_list(labels)}})),
        &[200, 202],
    )
    .await
    .map(|_| ())
}

pub async fn delete_server(credentials: &Value, server_id: &str) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    // See the note in hetzner::delete_server: an absent server is the
    // outcome we want, not an error.
    let Some(server) = server_detail(&auth, server_id).await? else {
        return Ok(());
    };
    let state = server
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    // UpCloud only deletes a stopped server, and stopping takes a while.
    // Rather than hold the caller up, ask for the stop and fail this
    // attempt; the caller retries the delete until the server is down.
    if state != "stopped" {
        if state == "started" {
            hard_stop(&auth, server_id).await?;
        }
        return Err(ProviderError::Api {
            provider: PROVIDER,
            status: 409,
            code: None,
            detail: format!("server is {state}, waiting for it to stop before deleting it"),
        });
    }
    request(
        &auth,
        Method::DELETE,
        &format!("/server/{server_id}"),
        &[("storages", "1"), ("backups", "delete")],
        None,
        &[204, 404],
    )
    .await
    .map(|_| ())
}

pub async fn list_floating_ips(credentials: &Value) -> ProviderResult<Vec<FloatingIp>> {
    let auth = auth(PROVIDER, credentials)?;
    let body = get(&auth, "/ip_address").await?;
    nested_items(&body, "ip_addresses", "ip_address")?
        .iter()
        .filter(|ip| is_floating(ip))
        .map(to_floating_ip)
        .collect()
}

pub async fn create_floating_ip(credentials: &Value, location: &str) -> ProviderResult<FloatingIp> {
    let auth = auth(PROVIDER, credentials)?;
    let zone = zone(&auth, location).await?;
    let body = json!({"ip_address": {"family": "IPv4", "zone": zone, "floating": "yes"}});
    let created = request(&auth, Method::POST, "/ip_address", &[], Some(&body), &[201]).await?;
    to_floating_ip(field(PROVIDER, &created, "ip_address")?)
}

/// Attach (`mac` set) or detach (`None`) a floating IP.
async fn attach(auth: &Auth, ip: &str, mac: Option<&str>) -> ProviderResult<()> {
    let body = json!({"ip_address": {"mac": mac}});
    request(
        auth,
        Method::PATCH,
        &format!("/ip_address/{ip}"),
        &[],
        Some(&body),
        &[200, 202],
    )
    .await
    .map(|_| ())
}

pub async fn assign_floating_ip(
    credentials: &Value,
    ip_id: &str,
    server_id: &str,
) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    let server = server_detail(&auth, server_id)
        .await?
        .ok_or_else(|| bad_request(PROVIDER, format!("no server '{server_id}'")))?;
    let mac = public_mac(&server).ok_or_else(|| ProviderError::Malformed {
        provider: PROVIDER,
        detail: format!("server '{server_id}' has no public IPv4 interface"),
    })?;
    attach(&auth, ip_id, Some(&mac)).await
}

pub async fn unassign_floating_ip(credentials: &Value, ip_id: &str) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    attach(&auth, ip_id, None).await
}

pub async fn list_volumes(credentials: &Value) -> ProviderResult<Vec<Volume>> {
    let auth = auth(PROVIDER, credentials)?;
    let body = get(&auth, "/storage/normal").await?;
    // Which servers a storage is attached to is only in its own details.
    let details = nested_items(&body, "storages", "storage")?
        .iter()
        .map(|storage| {
            let auth = &auth;
            async move {
                let uuid = text(field(PROVIDER, storage, "uuid")?);
                let detail = get(auth, &format!("/storage/{uuid}")).await?;
                to_volume(field(PROVIDER, &detail, "storage")?)
            }
        });
    try_join_all(details).await
}

pub async fn delete_volume(credentials: &Value, volume_id: &str) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    request(
        &auth,
        Method::DELETE,
        &format!("/storage/{volume_id}"),
        &[("backups", "keep")],
        None,
        &[200, 204, 404],
    )
    .await
    .map(|_| ())
}

pub async fn volume_prices(credentials: &Value) -> ProviderResult<VolumePrices> {
    let auth = auth(PROVIDER, credentials)?;
    to_volume_prices(&get(&auth, "/price").await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zones_collapse_to_cities() {
        assert_eq!(base_city("fi-hel2"), "hel");
        assert_eq!(base_city("us-nyc1"), "nyc");
        assert_eq!(base_city("fra"), "fra");
        let zones = [
            json!({"id": "fi-hel1"}),
            json!({"id": "fi-hel2"}),
            json!({"id": "de-fra1"}),
        ];
        let by_city = zones_by_city(&zones.iter().collect::<Vec<_>>()).unwrap();
        assert_eq!(by_city["hel"].0, "fi-hel2");
        assert_eq!(by_city["fra"].0, "de-fra1");
    }

    #[test]
    fn image_codes_read_like_hetzners() {
        assert_eq!(image_code("Debian GNU/Linux 13 (Trixie)"), "debian-13");
        assert_eq!(
            image_code("Ubuntu Server 24.04 LTS (Noble Numbat)"),
            "ubuntu-24-04"
        );
        assert_eq!(
            image_code("Ubuntu Server 24.04 LTS (with NVIDIA drivers & CUDA)"),
            "ubuntu-24-04-with-nvidia-drivers-cuda"
        );
        assert_eq!(image_code("UpCloud K8s 1.36"), "upcloud-k8s-1-36");
        assert_eq!(
            image_code("Windows Server 2025 Standard"),
            "windows-2025-standard"
        );
        assert_eq!(image_code("Rocky Linux 10"), "rocky-linux-10");
    }

    #[test]
    fn images_resolve_by_code_title_or_uuid() {
        let templates = vec![json!({"uuid": "u-13", "title": "Debian GNU/Linux 13 (Trixie)"})];
        assert_eq!(
            template_uuid(&templates, "debian-13").as_deref(),
            Some("u-13")
        );
        assert_eq!(template_uuid(&templates, "u-13").as_deref(), Some("u-13"));
        assert_eq!(
            template_uuid(&templates, "Debian GNU/Linux 13 (Trixie)").as_deref(),
            Some("u-13")
        );
        assert_eq!(template_uuid(&templates, "debian-12"), None);
    }

    #[test]
    fn servers_map_from_the_api_shape() {
        let server = to_server(&json!({
            "uuid": "0062-abc", "title": "web", "state": "started",
            "plan": "STARTER-1xCPU-1GB", "zone": "fi-hel2",
            "ip_addresses": {"ip_address": [
                {"access": "utility", "address": "10.0.0.1", "family": "IPv4"},
                {"access": "public", "address": "2a04::1", "family": "IPv6"},
                {"access": "public", "address": "5.5.5.5", "family": "IPv4", "floating": "yes"},
                {"access": "public", "address": "94.237.12.151", "family": "IPv4"},
            ]},
            "labels": {"label": [{"key": "uzcode-group", "value": "bastion"}]},
        }))
        .unwrap();
        assert_eq!(server.id, "0062-abc");
        assert_eq!(server.city, "hel");
        assert_eq!(server.location, "fi-hel2");
        assert_eq!(server.public_ip4.as_deref(), Some("94.237.12.151"));
        assert_eq!(server.public_ip6.as_deref(), Some("2a04::1"));
        assert_eq!(server.labels["uzcode-group"], "bastion");
    }

    #[test]
    fn labels_go_out_as_a_list() {
        let labels: Labels = [("uzcode-group".to_string(), "bastion".to_string())].into();
        assert_eq!(
            label_list(&labels),
            json!({"label": [{"key": "uzcode-group", "value": "bastion"}]})
        );
    }

    #[test]
    fn floating_ips_attach_to_the_public_ipv4_interface() {
        let server = json!({"networking": {"interfaces": {"interface": [
            {"type": "utility", "mac": "aa:aa", "ip_addresses": {"ip_address": [{"family": "IPv4"}]}},
            {"type": "public", "mac": "bb:bb", "ip_addresses": {"ip_address": [{"family": "IPv6"}]}},
            {"type": "public", "mac": "cc:cc", "ip_addresses": {"ip_address": [{"family": "IPv4"}]}},
        ]}}});
        assert_eq!(public_mac(&server).as_deref(), Some("cc:cc"));
        assert_eq!(public_mac(&json!({})), None);
    }

    #[test]
    fn floating_ips_map_from_the_api_shape() {
        let list = json!({"ip_addresses": {"ip_address": [
            {"access": "public", "address": "1.1.1.1", "family": "IPv4", "floating": "no", "zone": "de-fra1"},
            {"access": "public", "address": "2.2.2.2", "family": "IPv4", "floating": "yes",
             "server": "0062-abc", "mac": "cc:cc", "zone": "de-fra1"},
            {"access": "public", "address": "3.3.3.3", "family": "IPv4", "floating": "yes", "zone": "fi-hel2"},
        ]}});
        let ips: Vec<FloatingIp> = nested_items(&list, "ip_addresses", "ip_address")
            .unwrap()
            .iter()
            .filter(|ip| is_floating(ip))
            .map(|ip| to_floating_ip(ip).unwrap())
            .collect();
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[0].id, "2.2.2.2");
        assert_eq!(ips[0].server.as_deref(), Some("0062-abc"));
        assert_eq!(ips[0].network_zone, "de-fra1");
        assert_eq!(ips[0].family, "ipv4");
        assert_eq!(ips[1].server, None);
    }

    #[test]
    fn volumes_map_from_the_api_shape() {
        let volume = to_volume(&json!({
            "uuid": "01-st", "title": "pvc-1", "size": 10, "zone": "de-fra1",
            "servers": {"server": ["0062-abc"]},
            "state": "online", "tier": "maxiops", "created": "2026-12-21T07:43:48Z",
        }))
        .unwrap();
        assert_eq!(volume.location, "de-fra1");
        assert_eq!(volume.servers, vec!["0062-abc"]);
        assert_eq!(volume.tier, "maxiops");
        assert!(volume.is_ready() && !volume.protected);
    }

    #[test]
    fn volumes_cost_by_zone_and_tier() {
        let prices = to_volume_prices(&json!({"prices": {"zone": [{
            "name": "de-fra1",
            "storage_maxiops": {"amount": 1, "price": 0.031},
            "storage_standard": {"amount": 1, "price": 0.0159},
            "server_plan_1xCPU-1GB": {"amount": 1, "price": 0.744},
        }]}}))
        .unwrap();
        let volume = |tier: &str| Volume {
            size_gb: 10,
            location: "de-fra1".into(),
            tier: tier.into(),
            ..Volume::default()
        };
        let standard = prices.monthly(&volume("standard")).unwrap();
        assert!((standard - 10.0 * 0.0159 / 100.0 * 672.0).abs() < 1e-9);
        assert!(prices.monthly(&volume("maxiops")).unwrap() > standard);
        assert_eq!(prices.monthly(&volume("hdd")), None);
    }

    #[test]
    fn prices_are_cents_per_hour() {
        let prices = to_prices(&json!({"prices": {"zone": [{
            "name": "fi-hel1",
            "firewall": {"amount": 1, "price": 0.5},
            "server_plan_1xCPU-2GB": {"amount": 1, "price": 2.2321},
        }]}}))
        .unwrap();
        assert_eq!(prices.len(), 1);
        assert_eq!(prices[0].server_type, "1xCPU-2GB");
        assert_eq!(prices[0].location, "fi-hel1");
        assert!((prices[0].hourly - 0.022321).abs() < 1e-9);
    }
}
