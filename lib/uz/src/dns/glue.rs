// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz dns glue`: the addresses the registry gives a zone's own name
//! servers (its glue), next to the ones our name servers give them, and
//! moving the glue at the registrar when they differ.
//!
//! A zone whose name servers are inside it (ns1.usecode.dev for
//! usecode.dev) is only found through the glue its registry keeps, which
//! only the registrar changes. When the name servers move (#121) the
//! glue has to follow, or every zone they serve stops resolving once the
//! old addresses go. The glue is read from the registry over RDAP; the
//! registrar's API changes it. Namecheap's is the one there is so far.

use super::{Fleet, names};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::BTreeMap;
use std::time::Duration;

/// Where RDAP queries start: it sends each on to the registry's server.
const RDAP: &str = "https://rdap.org";
const NAMECHEAP_API: &str = "https://api.namecheap.com/xml.response";
const IPIFY: &str = "https://api.ipify.org";

/// One of a zone's own name servers: its glue at the registry, and the
/// addresses our name servers give it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// Without the final dot: `ns1.usecode.dev`.
    pub name: String,
    pub glue: Vec<String>,
    pub ours: Vec<String>,
}

impl Host {
    pub fn moved(&self) -> bool {
        let mut glue = self.glue.clone();
        let mut ours = self.ours.clone();
        glue.sort();
        ours.sort();
        glue != ours
    }
}

/// The name servers the registry delegates `zone` to (`delegated`, as
/// RDAP names them) that are inside it, with the A records `records`
/// gives each. `zone` ends with a dot.
pub fn own_name_servers(
    zone: &str,
    delegated: &[String],
    records: &super::Records,
) -> Vec<(String, Vec<String>)> {
    let bare = zone.trim_end_matches('.');
    delegated
        .iter()
        .map(|n| n.trim_end_matches('.').to_lowercase())
        .filter(|n| n == bare || n.ends_with(&format!(".{bare}")))
        .map(|n| {
            let a = records
                .get(&(format!("{n}."), "A".to_string()))
                .map(|s| s.records.clone())
                .unwrap_or_default();
            (n, a)
        })
        .collect()
}

/// The name servers RDAP's answer for a domain names.
pub fn delegation(domain: &serde_json::Value) -> Vec<String> {
    domain["nameservers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n["ldhName"].as_str().map(str::to_string))
        .collect()
}

fn client() -> Result<reqwest::Client> {
    let _ = rustls_graviola::default_provider().install_default();
    // rdap.org turns away requests that say no User-Agent.
    Ok(reqwest::Client::builder()
        .user_agent(concat!("uz/", env!("UZCODE_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?)
}

async fn rdap(client: &reqwest::Client, path: &str) -> Result<serde_json::Value> {
    let url = format!("{RDAP}/{path}");
    client
        .get(&url)
        .header("Accept", "application/rdap+json")
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .with_context(|| format!("asking {url}"))?
        .json()
        .await
        .with_context(|| format!("reading {url}"))
}

/// The IPv4 glue the registry has for `host`.
async fn registry_glue(client: &reqwest::Client, host: &str) -> Result<Vec<String>> {
    let v = rdap(client, &format!("nameserver/{host}")).await?;
    Ok(v["ipAddresses"]["v4"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a.as_str().map(str::to_string))
        .collect())
}

/// The registrar of `zone`, as its registry says.
pub fn registrar(domain: &serde_json::Value) -> Option<String> {
    domain["entities"].as_array()?.iter().find_map(|e| {
        let roles = e["roles"].as_array()?;
        if !roles.iter().any(|r| r == "registrar") {
            return None;
        }
        e["vcardArray"][1].as_array()?.iter().find_map(|v| {
            (v[0] == "fn")
                .then(|| v[3].as_str().map(str::to_string))
                .flatten()
        })
    })
}

/// `uz dns glue ZONE [--apply]`.
pub async fn glue(context: &str, zone: &str, apply: bool) -> Result<bool> {
    let zone = names::zone(zone)?;
    let fleet = Fleet::connect(context).await?;
    let pdns = fleet
        .up()
        .next()
        .ok_or_else(|| anyhow!("no name server answers: {}", fleet.down().join("; ")))?;
    let records = pdns
        .records(&zone)
        .await?
        .ok_or_else(|| anyhow!("{} has no {zone}", pdns.name))?;
    let bare = zone.trim_end_matches('.');
    let client = client()?;
    let domain = rdap(&client, &format!("domain/{bare}")).await?;
    let own = own_name_servers(&zone, &delegation(&domain), &records);
    if own.is_empty() {
        println!(
            "the name servers {bare} is delegated to aren't inside it: it has no glue to keep"
        );
        return Ok(true);
    }
    let mut hosts = Vec::new();
    for (name, ours) in own {
        let glue = registry_glue(&client, &name).await?;
        hosts.push(Host { name, glue, ours });
    }
    let width = hosts.iter().map(|h| h.name.len()).max().unwrap_or(0);
    for h in &hosts {
        let state = if h.moved() { "  differs" } else { "" };
        println!(
            "{:width$}  registry {:<16} ours {}{state}",
            h.name,
            h.glue.join(", "),
            h.ours.join(", ")
        );
    }
    let moved: Vec<&Host> = hosts.iter().filter(|h| h.moved()).collect();
    if moved.is_empty() {
        println!("the registry's glue for {bare} is what our name servers say");
        return Ok(true);
    }
    let registrar = registrar(&domain).unwrap_or_else(|| "an unknown registrar".into());
    if !apply {
        println!("`uz dns glue {bare} --apply` moves it at {registrar}");
        return Ok(false);
    }
    if !registrar.to_lowercase().contains("namecheap") {
        bail!("{bare} is at {registrar}: uz moves glue at Namecheap only so far");
    }
    let nc = Namecheap::connect(&client).await?;
    for h in moved {
        let (Some(old), Some(new)) = (h.glue.first(), h.ours.first()) else {
            bail!(
                "{}: the registry or our name servers give it no address",
                h.name
            );
        };
        nc.move_glue(bare, &h.name, old, new).await?;
        println!("{}: glue moved at Namecheap, {old} -> {new}", h.name);
    }
    println!(
        "the registry takes a few minutes to publish it; resolvers keep the old glue \
         until its TTL runs out"
    );
    Ok(true)
}

/// Namecheap's API: `NAMECHEAP_API_USER` and `NAMECHEAP_API_KEY`, else
/// `namecheap.user` and `namecheap.key` in the secrets. It only answers
/// calls from an address on the account's allowlist, which it also wants
/// named in each call: `NAMECHEAP_CLIENT_IP`, else this machine's public
/// IPv4.
struct Namecheap<'a> {
    client: &'a reqwest::Client,
    user: String,
    key: String,
    ip: String,
}

impl<'a> Namecheap<'a> {
    async fn connect(client: &'a reqwest::Client) -> Result<Namecheap<'a>> {
        let mut creds = crate::vm::Credentials::default();
        let user = creds.get("NAMECHEAP_API_USER", "namecheap.user")?;
        let key = creds.get("NAMECHEAP_API_KEY", "namecheap.key")?;
        let ip = match std::env::var("NAMECHEAP_CLIENT_IP")
            .ok()
            .filter(|ip| !ip.is_empty())
        {
            Some(ip) => ip,
            None => client
                .get(IPIFY)
                .send()
                .await
                .and_then(|r| r.error_for_status())
                .context("finding this machine's public address (or set NAMECHEAP_CLIENT_IP)")?
                .text()
                .await?
                .trim()
                .to_string(),
        };
        Ok(Namecheap {
            client,
            user,
            key,
            ip,
        })
    }

    async fn call(&self, command: &str, args: &[(&str, &str)]) -> Result<String> {
        let mut query: Vec<(&str, &str)> = vec![
            ("ApiUser", &self.user),
            ("ApiKey", &self.key),
            ("UserName", &self.user),
            ("ClientIp", &self.ip),
            ("Command", command),
        ];
        query.extend_from_slice(args);
        let body = self
            .client
            .get(NAMECHEAP_API)
            .query(&query)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .with_context(|| format!("calling Namecheap's {command}"))?
            .text()
            .await?;
        namecheap_ok(&body).map_err(|e| {
            anyhow!(
                "Namecheap's {command}: {e} (calls come from {}, which has to be on the API \
                 allowlist)",
                self.ip
            )
        })?;
        Ok(body)
    }

    /// Moves the glue of `host` (a name server inside `domain`) from
    /// `old` to `new`.
    async fn move_glue(&self, domain: &str, host: &str, old: &str, new: &str) -> Result<()> {
        let (sld, tld) = domain
            .split_once('.')
            .ok_or_else(|| anyhow!("{domain} isn't a registered domain"))?;
        let body = self
            .call(
                "namecheap.domains.ns.update",
                &[
                    ("SLD", sld),
                    ("TLD", tld),
                    ("Nameserver", host),
                    ("OldIP", old),
                    ("IP", new),
                ],
            )
            .await?;
        if !body.contains("IsSuccess=\"true\"") {
            bail!(
                "Namecheap didn't say it moved {host}'s glue: {}",
                body.trim()
            );
        }
        Ok(())
    }
}

/// Whether a Namecheap API response says OK, else its errors.
pub fn namecheap_ok(body: &str) -> Result<()> {
    let doc = roxmltree::Document::parse(body).context("Namecheap's answer isn't XML")?;
    let root = doc.root_element();
    if root.attribute("Status") == Some("OK") {
        return Ok(());
    }
    let errors: BTreeMap<String, String> = root
        .descendants()
        .filter(|n| n.has_tag_name("Error"))
        .map(|n| {
            (
                n.attribute("Number").unwrap_or_default().to_string(),
                n.text().unwrap_or_default().trim().to_string(),
            )
        })
        .collect();
    if errors.is_empty() {
        bail!("status {}", root.attribute("Status").unwrap_or("missing"));
    }
    bail!(
        "{}",
        errors
            .iter()
            .map(|(n, t)| format!("{t} ({n})"))
            .collect::<Vec<_>>()
            .join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::pdns::RRset;

    fn set(records: &[&str]) -> RRset {
        RRset {
            ttl: 3600,
            records: records.iter().map(|r| r.to_string()).collect(),
        }
    }

    #[test]
    fn only_name_servers_inside_the_zone_have_glue() {
        let mut r = crate::dns::Records::new();
        let z = "usecode.dev.";
        r.insert(
            ("ns1.usecode.dev.".into(), "A".into()),
            set(&["167.233.186.224"]),
        );
        r.insert(
            ("ns2.usecode.dev.".into(), "A".into()),
            set(&["91.98.103.115"]),
        );
        let domain = serde_json::json!({"nameservers": [
            {"ldhName": "ns1.usecode.dev"}, {"ldhName": "NS2.USECODE.DEV"},
            {"ldhName": "ns.example.com"},
        ]});
        let own = own_name_servers(z, &delegation(&domain), &r);
        assert_eq!(
            own,
            [
                (
                    "ns1.usecode.dev".to_string(),
                    vec!["167.233.186.224".to_string()]
                ),
                (
                    "ns2.usecode.dev".to_string(),
                    vec!["91.98.103.115".to_string()]
                ),
            ]
        );
        let h = Host {
            name: "ns1.usecode.dev".into(),
            glue: vec!["188.245.20.249".into()],
            ours: own[0].1.clone(),
        };
        assert!(h.moved());
        assert!(
            !Host {
                glue: h.ours.clone(),
                ..h
            }
            .moved()
        );
        // Delegated elsewhere (sahmava.com to ns1.usecode.dev): no glue.
        let away = serde_json::json!({"nameservers": [{"ldhName": "ns1.usecode.dev"}]});
        assert!(own_name_servers("sahmava.com.", &delegation(&away), &r).is_empty());
    }

    #[test]
    fn the_registrar_is_read_from_rdap() {
        let d = serde_json::json!({"entities": [
            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Someone"]]]},
            {"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                ["fn", {}, "text", "Namecheap Inc."]]]},
        ]});
        assert_eq!(registrar(&d).as_deref(), Some("Namecheap Inc."));
    }

    #[test]
    fn namecheap_errors_are_said() {
        assert!(namecheap_ok(r#"<ApiResponse Status="OK"><Errors/></ApiResponse>"#).is_ok());
        let e = namecheap_ok(
            r#"<?xml version="1.0"?><ApiResponse Status="ERROR"><Errors>
            <Error Number="1011150">Invalid request IP: 203.0.113.9</Error></Errors></ApiResponse>"#,
        )
        .unwrap_err();
        assert!(e.to_string().contains("Invalid request IP"), "{e}");
    }
}
