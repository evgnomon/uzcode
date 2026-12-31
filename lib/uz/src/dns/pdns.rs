// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! PowerDNS's HTTP API, for one instance, through a `kubectl
//! port-forward` to its pod: the API only answers on the pod's loopback.

use crate::kube::cloudflare::{client, send};
use crate::kube::remote::{Forward, port_forward};
use crate::kube::roles::dns::{API_PORT, NAMESPACE};
use anyhow::{Result, anyhow, bail};
use reqwest::Method;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const BASE: &str = "/api/v1/servers/localhost";

/// An RRset: every record of one name and type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RRset {
    pub ttl: u32,
    /// The contents, sorted.
    pub records: Vec<String>,
}

/// A zone's RRsets by (name, type), without the SOA, which each instance
/// keeps itself.
pub type Records = BTreeMap<(String, String), RRset>;

pub struct Pdns {
    /// `pdns-<n>`.
    pub name: String,
    url: String,
    key: String,
    _forward: Forward,
}

impl Pdns {
    pub async fn connect(context: &str, name: &str, key: &str) -> Result<Pdns> {
        let forward =
            port_forward(context, NAMESPACE, &format!("deployment/{name}"), API_PORT).await?;
        Ok(Pdns {
            name: name.to_string(),
            url: format!("{}{BASE}", forward.url),
            key: key.to_string(),
            _forward: forward,
        })
    }

    async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let what = format!("{} {method} {path}", self.name);
        let url = format!("{}{path}", self.url);
        let reply = send(&what, || {
            let req = client()
                .request(method.clone(), &url)
                .header("X-API-Key", &self.key);
            match body {
                Some(b) => req.json(b),
                None => req,
            }
        })
        .await?;
        let status = reply.status();
        let text = reply.text().await?;
        let json: Value = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        if !status.is_success() {
            let why = json["error"]
                .as_str()
                .map_or_else(|| json.to_string(), str::to_string);
            bail!("{what}: HTTP {status}: {why}");
        }
        Ok(json)
    }

    /// The zones it has, as `example.com.`.
    pub async fn zones(&self) -> Result<Vec<String>> {
        let list = self.call(Method::GET, "/zones", None).await?;
        let mut zones: Vec<String> = list
            .as_array()
            .ok_or_else(|| anyhow!("{}: no zone list in {list}", self.name))?
            .iter()
            .filter_map(|z| z["name"].as_str().map(str::to_string))
            .collect();
        zones.sort();
        Ok(zones)
    }

    /// The zone's records, or None when it doesn't have the zone.
    pub async fn records(&self, zone: &str) -> Result<Option<Records>> {
        Ok(self.zone(zone).await?.as_ref().map(parse_records))
    }

    /// The zone as the API has it, with its comments, or None when it
    /// doesn't have the zone.
    pub async fn zone(&self, zone: &str) -> Result<Option<Value>> {
        if !self.zones().await?.iter().any(|z| z == zone) {
            return Ok(None);
        }
        let z = self
            .call(Method::GET, &format!("/zones/{zone}"), None)
            .await?;
        Ok(Some(z))
    }

    /// Makes `zone` with `records` (which hold its NS records), and an SOA
    /// naming its first name server: without one, PowerDNS puts in its
    /// own `a.misconfigured.dns.server.invalid`.
    pub async fn create_zone(&self, zone: &str, records: &Records) -> Result<()> {
        let mut rrsets: Vec<Value> = records
            .iter()
            .map(|((name, kind), set)| {
                json!({
                    "name": name,
                    "type": kind,
                    "ttl": set.ttl,
                    "records": set.records.iter().map(|c| json!({"content": c, "disabled": false})).collect::<Vec<_>>(),
                })
            })
            .collect();
        if let Some(soa) = soa(zone, records) {
            rrsets.push(json!({
                "name": zone,
                "type": "SOA",
                "ttl": SOA_TTL,
                "records": [{"content": soa, "disabled": false}],
            }));
        }
        let body = json!({
            "name": zone,
            "kind": "Native",
            "nameservers": [],
            "soa_edit_api": "DEFAULT",
            "rrsets": rrsets,
        });
        self.call(Method::POST, "/zones", Some(&body)).await?;
        Ok(())
    }

    pub async fn delete_zone(&self, zone: &str) -> Result<()> {
        self.call(Method::DELETE, &format!("/zones/{zone}"), None)
            .await?;
        Ok(())
    }

    /// Sets each (name, type) to its RRset, or deletes it for None.
    pub async fn patch(
        &self,
        zone: &str,
        changes: &BTreeMap<(String, String), Option<RRset>>,
    ) -> Result<()> {
        self.patch_commented(zone, changes, None).await
    }

    /// [`Pdns::patch`], with `comment` as the comment of the RRsets it
    /// sets. Without one, their comments stay as they are.
    pub async fn patch_commented(
        &self,
        zone: &str,
        changes: &BTreeMap<(String, String), Option<RRset>>,
        comment: Option<&str>,
    ) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        self.call(
            Method::PATCH,
            &format!("/zones/{zone}"),
            Some(&json!({"rrsets": rrsets(changes, comment)})),
        )
        .await?;
        Ok(())
    }
}

/// `changes` as the API takes them. What goes comes first: PowerDNS takes
/// them in order, and refuses an A record while the name's CNAME is still
/// there.
fn rrsets(
    changes: &BTreeMap<(String, String), Option<RRset>>,
    comment: Option<&str>,
) -> Vec<Value> {
    let (gone, set): (Vec<_>, Vec<_>) = changes.iter().partition(|(_, set)| set.is_none());
    gone.into_iter()
        .chain(set)
        .map(|((name, kind), set)| match set {
            Some(set) => {
                let mut rrset = json!({
                    "name": name,
                    "type": kind,
                    "ttl": set.ttl,
                    "changetype": "REPLACE",
                    "records": set.records.iter().map(|c| json!({"content": c, "disabled": false})).collect::<Vec<_>>(),
                });
                if let Some(c) = comment {
                    rrset["comments"] = json!([{"content": c, "account": "uz"}]);
                }
                rrset
            }
            None => json!({"name": name, "type": kind, "changetype": "DELETE"}),
        })
        .collect()
}

/// The TTL of the SOA records `uz` makes.
const SOA_TTL: u32 = 3600;

/// The SOA a new zone gets: its first name server as the primary and
/// `hostmaster` in the zone as the contact. The serial starts at 0, for
/// PowerDNS's `soa_edit_api` to set. None without NS records.
pub fn soa(zone: &str, records: &Records) -> Option<String> {
    let ns = primary(zone, records)?;
    Some(format!("{ns} hostmaster.{zone} 0 10800 3600 604800 3600"))
}

/// The zone's first name server, as an SOA names it.
fn primary<'a>(zone: &str, records: &'a Records) -> Option<&'a String> {
    records
        .get(&(zone.to_string(), "NS".to_string()))?
        .records
        .first()
}

/// The zone's SOA from the API: its TTL and content.
pub fn parse_soa(zone: &Value) -> Option<(u32, String)> {
    let r = zone["rrsets"]
        .as_array()?
        .iter()
        .find(|r| r["type"] == "SOA")?;
    let content = r["records"].as_array()?.first()?["content"].as_str()?;
    Some((
        r["ttl"].as_u64().unwrap_or(SOA_TTL as u64) as u32,
        content.to_string(),
    ))
}

/// `now`, an SOA of `zone`, naming the zone's first name server as its
/// primary, with the serial one up and the rest kept; None when it names
/// it already, or the zone has no NS records.
pub fn fixed_soa(now: &str, zone: &str, records: &Records) -> Option<String> {
    let ns = primary(zone, records)?;
    let fields: Vec<&str> = now.split_whitespace().collect();
    if fields.len() != 7 || fields[0] == ns {
        return None;
    }
    let serial: u64 = fields[2].parse().ok()?;
    Some(format!(
        "{ns} {} {} {}",
        fields[1],
        serial + 1,
        fields[3..].join(" ")
    ))
}

/// The RRsets of a zone from the API, without the SOA.
pub fn parse_records(zone: &Value) -> Records {
    zone["rrsets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r["type"] != "SOA")
        .filter_map(|r| {
            let mut records: Vec<String> = r["records"]
                .as_array()?
                .iter()
                .filter(|c| c["disabled"] != true)
                .filter_map(|c| c["content"].as_str().map(str::to_string))
                .collect();
            records.sort();
            Some((
                (
                    r["name"].as_str()?.to_string(),
                    r["type"].as_str()?.to_string(),
                ),
                RRset {
                    ttl: r["ttl"].as_u64().unwrap_or(3600) as u32,
                    records,
                },
            ))
        })
        .filter(|(_, set)| !set.records.is_empty())
        .collect()
}

/// What makes `to` the same as `from`.
pub fn diff(from: &Records, to: &Records) -> BTreeMap<(String, String), Option<RRset>> {
    let mut changes = BTreeMap::new();
    for (key, set) in from {
        if to.get(key) != Some(set) {
            changes.insert(key.clone(), Some(set.clone()));
        }
    }
    for key in to.keys() {
        if !from.contains_key(key) {
            changes.insert(key.clone(), None);
        }
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(ttl: u32, records: &[&str]) -> RRset {
        RRset {
            ttl,
            records: records.iter().map(|r| r.to_string()).collect(),
        }
    }

    fn key(name: &str, kind: &str) -> (String, String) {
        (name.into(), kind.into())
    }

    fn ns(zone: &str, servers: &[&str]) -> Records {
        Records::from([(key(zone, "NS"), set(3600, servers))])
    }

    #[test]
    fn a_cname_goes_before_the_address_that_takes_its_place() {
        let changes = BTreeMap::from([
            (
                key("www.example.com.", "A"),
                Some(set(300, &["192.0.2.10"])),
            ),
            (key("www.example.com.", "CNAME"), None),
        ]);
        let sent = rrsets(&changes, None);
        assert_eq!(sent[0]["type"], "CNAME");
        assert_eq!(sent[0]["changetype"], "DELETE");
        assert_eq!(sent[1]["type"], "A");
        assert_eq!(sent[1]["records"][0]["content"], "192.0.2.10");
    }

    #[test]
    fn a_new_soa_names_the_first_name_server() {
        let r = ns("example.com.", &["ns1.uzcode.ai.", "ns2.uzcode.ai."]);
        assert_eq!(
            soa("example.com.", &r).as_deref(),
            Some("ns1.uzcode.ai. hostmaster.example.com. 0 10800 3600 604800 3600")
        );
        assert_eq!(soa("example.com.", &Records::new()), None);
    }

    #[test]
    fn fixes_the_placeholder_soa_once() {
        let r = ns("example.com.", &["ns1.uzcode.ai.", "ns2.uzcode.ai."]);
        let now = "a.misconfigured.dns.server.invalid. hostmaster.example.com. 2026121301 10800 3600 604800 3600";
        let fixed = fixed_soa(now, "example.com.", &r).unwrap();
        assert_eq!(
            fixed,
            "ns1.uzcode.ai. hostmaster.example.com. 2026121302 10800 3600 604800 3600"
        );
        assert_eq!(fixed_soa(&fixed, "example.com.", &r), None);
        assert_eq!(fixed_soa(now, "example.com.", &Records::new()), None);
    }

    #[test]
    fn reads_the_soa() {
        let z = json!({"rrsets": [
            {"name": "example.com.", "type": "NS", "ttl": 3600, "records": [{"content": "ns1.example.com.", "disabled": false}]},
            {"name": "example.com.", "type": "SOA", "ttl": 300, "records": [{"content": "x", "disabled": false}]},
        ]});
        assert_eq!(parse_soa(&z), Some((300, "x".to_string())));
    }

    #[test]
    fn reads_rrsets_without_the_soa() {
        let z = json!({"rrsets": [
            {"name": "example.com.", "type": "SOA", "ttl": 3600, "records": [{"content": "x", "disabled": false}]},
            {"name": "example.com.", "type": "A", "ttl": 300, "records": [
                {"content": "192.0.2.2", "disabled": false},
                {"content": "192.0.2.1", "disabled": false},
                {"content": "192.0.2.9", "disabled": true},
            ]},
        ]});
        let r = parse_records(&z);
        assert_eq!(r.len(), 1);
        assert_eq!(
            r[&key("example.com.", "A")],
            set(300, &["192.0.2.1", "192.0.2.2"])
        );
    }

    #[test]
    fn diff_replaces_and_deletes() {
        let from = Records::from([
            (key("a.", "A"), set(300, &["192.0.2.1"])),
            (key("b.", "A"), set(300, &["192.0.2.2"])),
        ]);
        let to = Records::from([
            (key("a.", "A"), set(300, &["192.0.2.1"])),
            (key("b.", "A"), set(60, &["192.0.2.2"])),
            (key("c.", "TXT"), set(300, &["\"x\""])),
        ]);
        let d = diff(&from, &to);
        assert_eq!(d.len(), 2);
        assert_eq!(d[&key("b.", "A")], Some(set(300, &["192.0.2.2"])));
        assert_eq!(d[&key("c.", "TXT")], None);
        assert!(diff(&from, &from).is_empty());
    }
}
