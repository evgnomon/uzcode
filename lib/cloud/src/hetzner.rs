// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Hetzner Cloud.

use std::collections::BTreeSet;

use reqwest::Method;
use serde_json::{Map, Value, json};

use crate::{
    Auth, Call, FloatingIp, Labels, Price, ProviderError, ProviderResult, Server, ServerSpec,
    Volume, VolumePrices, api_base, auth, bad_request, call, existing_ssh_key, field, items,
    merged, opt_str, ssh_key_ids, ssh_key_name, text, truthy,
};

const PROVIDER: &str = "hetzner";
const API_BASE: &str = "https://api.hetzner.cloud/v1";

/// City, Hetzner location and network zone. The uzcode API's city codes
/// drop the trailing datacenter number, since each city maps to exactly one
/// Hetzner location. A Floating IP moves anywhere in its network zone
/// (https://docs.hetzner.com/cloud/floating-ips/faq/).
const LOCATIONS: &[(&str, &str, &str)] = &[
    ("ash", "ash", "us-east"),
    ("fsn", "fsn1", "eu-central"),
    ("hel", "hel1", "eu-central"),
    ("hil", "hil", "us-west"),
    ("nbg", "nbg1", "eu-central"),
    ("sin", "sin", "ap-southeast"),
];

fn city(location: &str) -> String {
    LOCATIONS
        .iter()
        .find(|(_, loc, _)| *loc == location)
        .map_or(location, |(city, _, _)| city)
        .to_string()
}

fn location(city: &str) -> String {
    LOCATIONS
        .iter()
        .find(|(c, _, _)| *c == city)
        .map_or(city, |(_, loc, _)| loc)
        .to_string()
}

pub(crate) fn network_zone(location: &str) -> String {
    LOCATIONS
        .iter()
        .find(|(_, loc, _)| *loc == location)
        .map_or(location, |(_, _, zone)| zone)
        .to_string()
}

/// The locations of a network zone; a zone this doesn't know is taken as
/// a location of its own, as [`network_zone`] does.
pub(crate) fn zone_locations(zone: &str) -> Vec<String> {
    let found: Vec<String> = LOCATIONS
        .iter()
        .filter(|(_, _, z)| *z == zone)
        .map(|(_, loc, _)| loc.to_string())
        .collect();
    if found.is_empty() {
        vec![zone.to_string()]
    } else {
        found
    }
}

fn nested<'a>(value: &'a Value, key: &str) -> &'a Value {
    value
        .get(key)
        .filter(|v| truthy(Some(v)))
        .unwrap_or(&Value::Null)
}

fn labels(value: &Value) -> Labels {
    value
        .get("labels")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(key, value)| (key.clone(), text(value)))
        .collect()
}

/// `key=value,key=value`, Hetzner's label selector for "all of these".
fn label_selector(labels: &Labels) -> String {
    labels
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn to_server(server: &Value) -> ProviderResult<Server> {
    let public_net = nested(server, "public_net");
    let location = opt_str(nested(server, "location"), "name").unwrap_or_default();
    Ok(Server {
        provider: PROVIDER.to_string(),
        id: text(field(PROVIDER, server, "id")?),
        name: text(field(PROVIDER, server, "name")?),
        status: text(field(PROVIDER, server, "status")?),
        server_type: opt_str(nested(server, "server_type"), "name").unwrap_or_default(),
        city: city(&location),
        location,
        public_ip4: opt_str(nested(public_net, "ipv4"), "ip"),
        public_ip6: opt_str(nested(public_net, "ipv6"), "ip"),
        labels: labels(server),
        created: opt_str(server, "created"),
    })
}

fn to_floating_ip(ip: &Value) -> ProviderResult<FloatingIp> {
    let home = nested(ip, "home_location");
    let location = opt_str(home, "name").unwrap_or_default();
    Ok(FloatingIp {
        provider: PROVIDER.to_string(),
        id: text(field(PROVIDER, ip, "id")?),
        name: opt_str(ip, "name").unwrap_or_default(),
        ip: text(field(PROVIDER, ip, "ip")?),
        family: opt_str(ip, "type").unwrap_or_default(),
        server: ip.get("server").filter(|s| !s.is_null()).map(text),
        network_zone: opt_str(home, "network_zone").unwrap_or_else(|| network_zone(&location)),
        location,
        labels: labels(ip),
    })
}

fn to_volume(volume: &Value) -> ProviderResult<Volume> {
    Ok(Volume {
        provider: PROVIDER.to_string(),
        id: text(field(PROVIDER, volume, "id")?),
        name: opt_str(volume, "name").unwrap_or_default(),
        size_gb: volume
            .get("size")
            .and_then(Value::as_u64)
            .unwrap_or_default(),
        location: opt_str(nested(volume, "location"), "name").unwrap_or_default(),
        servers: volume
            .get("server")
            .filter(|s| !s.is_null())
            .map(text)
            .into_iter()
            .collect(),
        labels: labels(volume),
        created: opt_str(volume, "created").unwrap_or_default(),
        protected: truthy(volume.pointer("/protection/delete")),
        state: opt_str(volume, "status").unwrap_or_default(),
        tier: String::new(),
    })
}

/// A price Hetzner spells as a decimal string.
fn amount(value: &Value) -> f64 {
    match value {
        Value::String(text) => text.parse().unwrap_or_default(),
        other => other.as_f64().unwrap_or_default(),
    }
}

fn to_prices(server_type: &Value) -> ProviderResult<Vec<Price>> {
    let name = text(field(PROVIDER, server_type, "name")?);
    Ok(server_type
        .get("prices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|price| Price {
            provider: PROVIDER.to_string(),
            server_type: name.clone(),
            location: price.get("location").map(text).unwrap_or_default(),
            hourly: amount(price.pointer("/price_hourly/net").unwrap_or(&Value::Null)),
        })
        .collect())
}

fn url(path: &str) -> String {
    format!("{}{path}", api_base(PROVIDER, API_BASE))
}

async fn get(auth: &Auth, path: &str, query: &[(&str, &str)]) -> ProviderResult<Value> {
    call(Call {
        provider: PROVIDER,
        auth,
        method: Method::GET,
        url: url(path),
        query,
        body: None,
        expect: &[200],
    })
    .await
}

async fn post(
    auth: &Auth,
    path: &str,
    body: Option<&Value>,
    expect: &[u16],
) -> ProviderResult<Value> {
    call(Call {
        provider: PROVIDER,
        auth,
        method: Method::POST,
        url: url(path),
        query: &[],
        body,
        expect,
    })
    .await
}

/// Every item of a paged list, 50 a page (Hetzner's most), following
/// `meta.pagination.next_page`.
async fn all(
    auth: &Auth,
    path: &str,
    key: &str,
    query: &[(&str, &str)],
) -> ProviderResult<Vec<Value>> {
    let mut found = Vec::new();
    let mut page = 1u64;
    loop {
        let page_text = page.to_string();
        let mut paged = vec![("per_page", "50"), ("page", page_text.as_str())];
        paged.extend_from_slice(query);
        let body = get(auth, path, &paged).await?;
        found.extend(items(PROVIDER, &body, key)?.iter().cloned());
        match body
            .pointer("/meta/pagination/next_page")
            .and_then(Value::as_u64)
        {
            Some(next) if next > page => page = next,
            _ => return Ok(found),
        }
    }
}

pub async fn list_servers(credentials: &Value, labels: &Labels) -> ProviderResult<Vec<Server>> {
    let auth = auth(PROVIDER, credentials)?;
    let selector = label_selector(labels);
    let query: Vec<(&str, &str)> = match selector.is_empty() {
        true => vec![],
        false => vec![("label_selector", selector.as_str())],
    };
    all(&auth, "/servers", "servers", &query)
        .await?
        .iter()
        .map(to_server)
        .collect()
}

/// The account's key called `name`, importing `public_key` under that name
/// when the account has neither it nor a copy of `public_key`.
async fn ssh_key(
    auth: &Auth,
    name: &str,
    public_key: Option<&str>,
) -> ProviderResult<Option<Value>> {
    let keys = all(auth, "/ssh_keys", "ssh_keys", &[]).await?;
    if let Some(id) = existing_ssh_key(&keys, name, public_key) {
        return Ok(Some(id));
    }
    let Some(public_key) = public_key.map(str::trim).filter(|k| !k.is_empty()) else {
        return Ok(None);
    };
    let created = post(
        auth,
        "/ssh_keys",
        Some(&json!({"name": name, "public_key": public_key})),
        &[201],
    )
    .await?;
    Ok(Some(
        field(PROVIDER, field(PROVIDER, &created, "ssh_key")?, "id")?.clone(),
    ))
}

pub async fn create_server(credentials: &Value, spec: &ServerSpec) -> ProviderResult<Server> {
    let auth = auth(PROVIDER, credentials)?;
    let mut body = Map::new();
    body.insert("name".into(), json!(spec.name));
    body.insert("server_type".into(), json!(spec.server_type));
    body.insert("image".into(), json!(spec.image));
    if let Some(city) = spec.location.as_deref().filter(|l| !l.is_empty()) {
        body.insert("location".into(), json!(location(city)));
    }
    let resolved = ssh_key(&auth, ssh_key_name(spec), spec.ssh_public_key.as_deref()).await?;
    let ssh_keys = ssh_key_ids(spec, resolved);
    if !ssh_keys.is_empty() {
        body.insert("ssh_keys".into(), json!(ssh_keys));
    }
    if let Some(user_data) = spec.user_data.as_deref().filter(|u| !u.is_empty()) {
        body.insert("user_data".into(), json!(user_data));
    }
    if !spec.labels.is_empty() {
        body.insert("labels".into(), json!(spec.labels));
    }
    let response = post(&auth, "/servers", Some(&Value::Object(body)), &[201]).await?;
    to_server(field(PROVIDER, &response, "server")?)
}

/// The cities a server type can be made in now. Hetzner keeps a type's
/// price in a location after it stops making it there (cpx11 in fsn1 since
/// 2026), so it's its `locations` with `available`, and its prices only
/// when it says nothing of its locations.
fn type_cities(server_type: &Value) -> BTreeSet<String> {
    if let Some(locations) = server_type.get("locations").and_then(Value::as_array) {
        return locations
            .iter()
            .filter(|l| l.get("available").and_then(Value::as_bool) != Some(false))
            .filter_map(|l| l.get("name").map(|n| city(&text(n))))
            .collect();
    }
    server_type
        .get("prices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|price| price.get("location").map(|l| city(&text(l))))
        .collect()
}

pub async fn list_server_types(credentials: &Value) -> ProviderResult<Vec<Value>> {
    let auth = auth(PROVIDER, credentials)?;
    let mut types = Vec::new();
    for server_type in all(&auth, "/server_types", "server_types", &[]).await? {
        if truthy(server_type.get("deprecated")) {
            continue;
        }
        let cities = type_cities(&server_type);
        types.push(json!({
            "provider_server_type": field(PROVIDER, &server_type, "name")?,
            "cpu": field(PROVIDER, &server_type, "cores")?,
            "memory_gb": field(PROVIDER, &server_type, "memory")?,
            "disk_gb": field(PROVIDER, &server_type, "disk")?,
            // `x86` or `arm`: an arm type runs none of the x86 images.
            "architecture": server_type.get("architecture").cloned().unwrap_or(Value::Null),
            "cities": cities,
        }));
    }
    Ok(types)
}

pub async fn prices(credentials: &Value) -> ProviderResult<Vec<Price>> {
    let auth = auth(PROVIDER, credentials)?;
    let mut prices = Vec::new();
    for server_type in all(&auth, "/server_types", "server_types", &[]).await? {
        prices.extend(to_prices(&server_type)?);
    }
    Ok(prices)
}

pub async fn list_locations(credentials: &Value) -> ProviderResult<Vec<Value>> {
    let auth = auth(PROVIDER, credentials)?;
    all(&auth, "/locations", "locations", &[])
        .await?
        .iter()
        .map(|location| {
            let name = text(field(PROVIDER, location, "name")?);
            Ok(merged(
                vec![
                    ("code", json!(city(&name))),
                    ("provider_location_code", json!(name)),
                ],
                location,
            ))
        })
        .collect()
}

pub async fn list_images(credentials: &Value) -> ProviderResult<Vec<Value>> {
    let auth = auth(PROVIDER, credentials)?;
    all(&auth, "/images", "images", &[("type", "system")])
        .await?
        .iter()
        .map(|image| {
            Ok(merged(
                vec![("code", field(PROVIDER, image, "name")?.clone())],
                image,
            ))
        })
        .collect()
}

/// Wait for the action a request started (`{"action": {"id", "status"}}`)
/// to finish, so the next request on the same resource isn't refused as
/// `locked`: an assign shows in the Floating IP before it's done.
async fn finish(auth: &Auth, started: &Value) -> ProviderResult<()> {
    let Some(id) = started.pointer("/action/id").map(text) else {
        return Ok(());
    };
    let mut status = started
        .pointer("/action/status")
        .map(text)
        .unwrap_or_default();
    for _ in 0..120 {
        match status.as_str() {
            "success" => return Ok(()),
            "error" => {
                return Err(ProviderError::Api {
                    provider: PROVIDER,
                    status: 500,
                    code: None,
                    detail: format!("action {id} failed"),
                });
            }
            _ => {}
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let body = get(auth, &format!("/actions/{id}"), &[]).await?;
        status = body.pointer("/action/status").map(text).unwrap_or_default();
    }
    Err(ProviderError::Api {
        provider: PROVIDER,
        status: 504,
        code: None,
        detail: format!("action {id} still running after a minute"),
    })
}

/// Hetzner wants a server id as a number in a request body.
fn numeric_id(id: &str) -> ProviderResult<Value> {
    id.parse::<u64>()
        .map(Value::from)
        .map_err(|_| bad_request(PROVIDER, format!("'{id}' is not a Hetzner server id")))
}

pub async fn power_off(credentials: &Value, server_id: &str) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    // A server that is gone is as off as it gets; one already off takes
    // the action as a no-op.
    let started = post(
        &auth,
        &format!("/servers/{server_id}/actions/poweroff"),
        None,
        &[201, 404],
    )
    .await?;
    finish(&auth, &started).await
}

pub async fn power_on(credentials: &Value, server_id: &str) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    // One already running takes the action as a no-op.
    let started = post(
        &auth,
        &format!("/servers/{server_id}/actions/poweron"),
        None,
        &[201],
    )
    .await?;
    finish(&auth, &started).await
}

pub async fn set_labels(
    credentials: &Value,
    server_id: &str,
    labels: &Labels,
) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    call(Call {
        provider: PROVIDER,
        auth: &auth,
        method: Method::PUT,
        url: url(&format!("/servers/{server_id}")),
        query: &[],
        body: Some(&json!({"labels": labels})),
        expect: &[200],
    })
    .await
    .map(|_| ())
}

pub async fn delete_server(credentials: &Value, server_id: &str) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    // 404 means the server is already gone, which is the state this call
    // exists to reach — treat it as success so a delete that is retried (or
    // raced with itself) converges instead of failing forever.
    call(Call {
        provider: PROVIDER,
        auth: &auth,
        method: Method::DELETE,
        url: url(&format!("/servers/{server_id}")),
        query: &[],
        body: None,
        expect: &[200, 404],
    })
    .await
    .map(|_| ())
}

pub async fn list_floating_ips(credentials: &Value) -> ProviderResult<Vec<FloatingIp>> {
    let auth = auth(PROVIDER, credentials)?;
    all(&auth, "/floating_ips", "floating_ips", &[])
        .await?
        .iter()
        .map(to_floating_ip)
        .collect()
}

pub async fn create_floating_ip(
    credentials: &Value,
    home: &str,
    name: &str,
    labels: &Labels,
) -> ProviderResult<FloatingIp> {
    let auth = auth(PROVIDER, credentials)?;
    let mut body = json!({"type": "ipv4", "home_location": location(home), "labels": labels});
    if !name.is_empty() {
        body["name"] = json!(name);
    }
    let created = post(&auth, "/floating_ips", Some(&body), &[201]).await?;
    to_floating_ip(field(PROVIDER, &created, "floating_ip")?)
}

pub async fn assign_floating_ip(
    credentials: &Value,
    ip_id: &str,
    server_id: &str,
) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    let body = json!({"server": numeric_id(server_id)?});
    let started = post(
        &auth,
        &format!("/floating_ips/{ip_id}/actions/assign"),
        Some(&body),
        &[201],
    )
    .await?;
    finish(&auth, &started).await
}

pub async fn unassign_floating_ip(credentials: &Value, ip_id: &str) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    let started = post(
        &auth,
        &format!("/floating_ips/{ip_id}/actions/unassign"),
        None,
        &[201],
    )
    .await?;
    finish(&auth, &started).await
}

pub async fn list_volumes(credentials: &Value) -> ProviderResult<Vec<Volume>> {
    let auth = auth(PROVIDER, credentials)?;
    all(&auth, "/volumes", "volumes", &[])
        .await?
        .iter()
        .map(to_volume)
        .collect()
}

pub async fn delete_volume(credentials: &Value, volume_id: &str) -> ProviderResult<()> {
    let auth = auth(PROVIDER, credentials)?;
    call(Call {
        provider: PROVIDER,
        auth: &auth,
        method: Method::DELETE,
        url: url(&format!("/volumes/{volume_id}")),
        query: &[],
        body: None,
        expect: &[200, 204, 404],
    })
    .await
    .map(|_| ())
}

/// `GET /pricing`: one price per GB and month for every location.
fn to_volume_prices(pricing: &Value) -> VolumePrices {
    let pricing = nested(pricing, "pricing");
    let per_gb = pricing
        .pointer("/volume/price_per_gb_month/net")
        .map(amount)
        .filter(|p| *p > 0.0);
    VolumePrices {
        currency: opt_str(pricing, "currency").unwrap_or_default(),
        per_gb: per_gb.map(|p| (String::new(), p)).into_iter().collect(),
    }
}

pub async fn volume_prices(credentials: &Value) -> ProviderResult<VolumePrices> {
    let auth = auth(PROVIDER, credentials)?;
    Ok(to_volume_prices(&get(&auth, "/pricing", &[]).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cities_drop_the_datacenter_number() {
        assert_eq!(city("fsn1"), "fsn");
        assert_eq!(city("unknown9"), "unknown9");
        assert_eq!(location("fsn"), "fsn1");
        assert_eq!(location("fsn1"), "fsn1");
        assert_eq!(location("xyz"), "xyz");
    }

    #[test]
    fn network_zones_group_locations() {
        assert_eq!(network_zone("nbg1"), "eu-central");
        assert_eq!(network_zone("hel1"), "eu-central");
        assert_eq!(network_zone("ash"), "us-east");
        assert_eq!(network_zone("new1"), "new1");
        assert_eq!(zone_locations("eu-central"), ["fsn1", "hel1", "nbg1"]);
        assert_eq!(zone_locations("new1"), ["new1"]);
    }

    #[test]
    fn servers_map_from_the_api_shape() {
        let server = to_server(&json!({
            "id": 42, "name": "web", "status": "running", "created": "2026-01-01T00:00:00+00:00",
            "server_type": {"name": "cx22"}, "location": {"name": "fsn1"},
            "public_net": {"ipv4": {"ip": "1.2.3.4"}, "ipv6": null},
            "labels": {"uzcode-group": "workers"},
        }))
        .unwrap();
        assert_eq!(server.id, "42");
        assert_eq!(server.city, "fsn");
        assert_eq!(server.location, "fsn1");
        assert_eq!(server.public_ip4.as_deref(), Some("1.2.3.4"));
        assert_eq!(server.public_ip6, None);
        assert_eq!(server.labels["uzcode-group"], "workers");
        assert_eq!(server.created.as_deref(), Some("2026-01-01T00:00:00+00:00"));
    }

    #[test]
    fn label_selectors_ask_for_all() {
        let labels: Labels = [("b", "2"), ("a", "1")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert_eq!(label_selector(&labels), "a=1,b=2");
        assert_eq!(label_selector(&Labels::new()), "");
    }

    #[test]
    fn floating_ips_map_from_the_api_shape() {
        let ip = to_floating_ip(&json!({
            "id": 7, "name": "ingress-a", "ip": "5.6.7.8", "type": "ipv4", "server": 42,
            "home_location": {"name": "fsn1", "network_zone": "eu-central"},
            "labels": {"uzcode-for": "ingress"},
        }))
        .unwrap();
        assert_eq!(ip.id, "7");
        assert_eq!(ip.server.as_deref(), Some("42"));
        assert_eq!(ip.location, "fsn1");
        assert_eq!(ip.network_zone, "eu-central");
        assert_eq!(ip.labels["uzcode-for"], "ingress");
        let free = to_floating_ip(&json!({
            "id": 8, "ip": "5.6.7.9", "type": "ipv4", "server": null,
            "home_location": {"name": "hel1"},
        }))
        .unwrap();
        assert_eq!(free.server, None);
        assert_eq!(free.network_zone, "eu-central");
    }

    #[test]
    fn volumes_map_from_the_api_shape() {
        let volume = to_volume(&json!({
            "id": 9, "name": "pvc-1", "size": 10, "server": 42,
            "location": {"name": "nbg1"}, "labels": {},
            "created": "2026-11-29T09:15:40Z", "status": "available",
            "protection": {"delete": true},
        }))
        .unwrap();
        assert_eq!(volume.location, "nbg1");
        assert_eq!(volume.servers, vec!["42"]);
        assert_eq!(volume.size_gb, 10);
        assert_eq!(volume.created, "2026-11-29T09:15:40Z");
        assert!(volume.protected && volume.is_ready());
        let free =
            to_volume(&json!({"id": 10, "server": null, "protection": {"delete": false}})).unwrap();
        assert!(free.servers.is_empty() && !free.protected && !free.is_ready());
    }

    #[test]
    fn volumes_cost_the_same_per_gb_everywhere() {
        let prices = to_volume_prices(&json!({"pricing": {
            "currency": "EUR",
            "volume": {"price_per_gb_month": {"net": "0.0572000000", "gross": "0.068"}},
        }}));
        assert_eq!(prices.currency, "EUR");
        let volume = Volume {
            size_gb: 10,
            location: "hel1".into(),
            ..Volume::default()
        };
        let monthly = prices.monthly(&volume).unwrap();
        assert!((monthly - 0.572).abs() < 1e-9);
    }

    #[test]
    fn prices_come_per_location_without_vat() {
        let prices = to_prices(&json!({
            "name": "cx23",
            "prices": [
                {"location": "fsn1", "price_hourly": {"net": "0.0060000000", "gross": "0.0071"}},
                {"location": "hel1", "price_hourly": {"net": "0.0065000000", "gross": "0.0077"}},
            ],
        }))
        .unwrap();
        assert_eq!(prices.len(), 2);
        assert_eq!(prices[0].location, "fsn1");
        assert!((prices[0].hourly - 0.006).abs() < 1e-9);
    }

    #[test]
    fn a_type_is_offered_only_where_it_is_made_now() {
        let prices = json!([{"location": "fsn1"}, {"location": "ash"}]);
        let cpx11 = json!({
            "name": "cpx11",
            "prices": prices,
            "locations": [
                {"name": "fsn1", "available": false},
                {"name": "ash", "available": true},
            ],
        });
        assert_eq!(type_cities(&cpx11), [city("ash")].into());
        let old = json!({"name": "cx23", "prices": prices});
        assert_eq!(type_cities(&old), [city("fsn1"), city("ash")].into());
    }

    #[test]
    fn server_ids_are_numbers_in_bodies() {
        assert_eq!(numeric_id("42").unwrap(), json!(42));
        assert!(numeric_id("abc").is_err());
    }
}
