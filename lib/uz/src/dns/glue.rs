// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz dns glue`: the addresses the registry gives a zone's own name
//! servers (its glue), next to the ones our name servers give them, and
//! moving the glue at the registrar when they differ, or registering it
//! when the registry has none yet.
//!
//! A zone whose name servers are inside it (ns1.usecode.dev for
//! usecode.dev) is only found through the glue its registry keeps, which
//! only the registrar changes. When the name servers move (#121) the
//! glue has to follow, or every zone they serve stops resolving once the
//! old addresses go. The glue is read from the registry over RDAP; the
//! registrar's API changes it. Namecheap's is the one there is so far.

use super::{Fleet, names};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// IANA's list of the registries' RDAP servers, by TLD. Asked directly, as
/// rdap.org, which forwards to them, turns you away after a few questions.
const RDAP_SERVERS: &str = "https://data.iana.org/rdap/dns.json";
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

/// The name servers of `zone` that are inside it, with the A records
/// `records` gives each: those the registry delegates it to (`delegated`,
/// as RDAP names them), and those its own NS records name, which the
/// registry needs glue for before it can delegate to them. `zone` ends
/// with a dot.
pub fn own_name_servers(
    zone: &str,
    delegated: &[String],
    records: &super::Records,
) -> Vec<(String, Vec<String>)> {
    let bare = zone.trim_end_matches('.');
    let named = records
        .get(&(zone.to_string(), "NS".to_string()))
        .map(|s| s.records.as_slice())
        .unwrap_or_default();
    delegated
        .iter()
        .chain(named)
        .map(|n| n.trim_end_matches('.').to_lowercase())
        .filter(|n| n == bare || n.ends_with(&format!(".{bare}")))
        .collect::<BTreeSet<_>>()
        .into_iter()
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

pub(super) fn client() -> Result<reqwest::Client> {
    let _ = rustls_graviola::default_provider().install_default();
    // Some RDAP servers turn away requests that say no User-Agent.
    Ok(reqwest::Client::builder()
        .user_agent(concat!("uz/", env!("UZCODE_VERSION")))
        // Verisign's hangs up on a connection used again.
        .pool_max_idle_per_host(0)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?)
}

/// The RDAP server of the registry `name` is in, from IANA's list.
fn rdap_server(list: &serde_json::Value, name: &str) -> Option<String> {
    let tld = name.rsplit('.').next()?;
    let service = list["services"].as_array()?.iter().find(|s| {
        s[0].as_array()
            .is_some_and(|tlds| tlds.iter().any(|t| t == tld))
    })?;
    let urls = service[1].as_array()?;
    urls.iter()
        .filter_map(|u| u.as_str())
        .find(|u| u.starts_with("https://"))
        .map(|u| u.trim_end_matches('/').to_string())
}

/// What the registry says of the `kind` (`domain`, `nameserver`) `name`,
/// `None` when it has no such thing, or no RDAP (.rs and .ir).
pub(super) async fn rdap(
    client: &reqwest::Client,
    kind: &str,
    name: &str,
) -> Result<Option<serde_json::Value>> {
    static SERVERS: tokio::sync::OnceCell<serde_json::Value> = tokio::sync::OnceCell::const_new();
    let servers = SERVERS
        .get_or_try_init(|| async {
            client
                .get(RDAP_SERVERS)
                .send()
                .await
                .and_then(|r| r.error_for_status())
                .with_context(|| format!("asking {RDAP_SERVERS}"))?
                .json()
                .await
                .with_context(|| format!("reading {RDAP_SERVERS}"))
        })
        .await?;
    let Some(server) = rdap_server(servers, name) else {
        return Ok(None);
    };
    let url = format!("{server}/{kind}/{name}");
    let mut tries = 1;
    let answer = loop {
        let sent = client
            .get(&url)
            .header("Accept", "application/rdap+json")
            .send()
            .await;
        match sent {
            Ok(answer) => break answer,
            Err(_) if tries < 4 => {
                tokio::time::sleep(Duration::from_secs(tries)).await;
                tries += 1;
            }
            Err(e) => return Err(e).with_context(|| format!("asking {url}")),
        }
    };
    if answer.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    answer
        .error_for_status()
        .with_context(|| format!("asking {url}"))?
        .json()
        .await
        .map(Some)
        .with_context(|| format!("reading {url}"))
}

/// The IPv4 glue the registry has for `host`, empty when it has none.
pub(super) async fn registry_glue(client: &reqwest::Client, host: &str) -> Result<Vec<String>> {
    let Some(v) = rdap(client, "nameserver", host).await? else {
        return Ok(Vec::new());
    };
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
    let domain = rdap(&client, "domain", bare)
        .await?
        .ok_or_else(|| anyhow!("no RDAP server knows {bare}"))?;
    let own = own_name_servers(&zone, &delegation(&domain), &records);
    if own.is_empty() {
        println!("the name servers of {bare} aren't inside it: it has no glue to keep");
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
        let glue = match h.glue.is_empty() {
            true => "none".to_string(),
            false => h.glue.join(", "),
        };
        println!(
            "{:width$}  registry {glue:<16} ours {}{state}",
            h.name,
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
        println!("`uz dns glue {bare} --apply` puts ours at {registrar}");
        return Ok(false);
    }
    if !registrar.to_lowercase().contains("namecheap") {
        bail!("{bare} is at {registrar}: uz moves glue at Namecheap only so far");
    }
    let nc = Namecheap::connect(&client).await?;
    for h in moved {
        let Some(new) = h.ours.first() else {
            bail!("{}: our name servers give it no address", h.name);
        };
        match h.glue.first() {
            Some(old) => {
                nc.move_glue(bare, &h.name, old, new).await?;
                println!("{}: glue moved at Namecheap, {old} -> {new}", h.name);
            }
            None => {
                nc.create_glue(bare, &h.name, new).await?;
                println!("{}: glue registered at Namecheap, {new}", h.name);
            }
        }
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
pub(super) struct Namecheap<'a> {
    client: &'a reqwest::Client,
    user: String,
    key: String,
    ip: String,
}

impl<'a> Namecheap<'a> {
    pub(super) async fn connect(client: &'a reqwest::Client) -> Result<Namecheap<'a>> {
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
        let (sld, tld) = split(domain)?;
        let args = [
            ("SLD", sld),
            ("TLD", tld),
            ("Nameserver", host),
            ("OldIP", old),
            ("IP", new),
        ];
        let body = self.call("namecheap.domains.ns.update", &args).await?;
        said_so(&body, "IsSuccess", &format!("moved {host}'s glue"))
    }

    /// Registers `host` (a name server inside `domain`) with its first glue.
    async fn create_glue(&self, domain: &str, host: &str, ip: &str) -> Result<()> {
        let (sld, tld) = split(domain)?;
        let args = [("SLD", sld), ("TLD", tld), ("Nameserver", host), ("IP", ip)];
        let body = self.call("namecheap.domains.ns.create", &args).await?;
        said_so(&body, "IsSuccess", &format!("registered {host}"))
    }

    /// Delegates `domain` to `servers`, in place of the ones it has.
    pub(super) async fn delegate(&self, domain: &str, servers: &[String]) -> Result<()> {
        let (sld, tld) = split(domain)?;
        let servers = servers.join(",");
        let args = [("SLD", sld), ("TLD", tld), ("Nameservers", &*servers)];
        let body = self.call("namecheap.domains.dns.setCustom", &args).await?;
        said_so(&body, "Updated", &format!("delegated {domain}"))
    }
}

/// `example` and `com`, as Namecheap takes a domain.
fn split(domain: &str) -> Result<(&str, &str)> {
    domain
        .split_once('.')
        .ok_or_else(|| anyhow!("{domain} isn't a registered domain"))
}

/// Whether the result in an OK response has `attribute` true: Namecheap's
/// word that it did `what`.
fn said_so(body: &str, attribute: &str, what: &str) -> Result<()> {
    let doc = roxmltree::Document::parse(body).context("Namecheap's answer isn't XML")?;
    let said = doc.descendants().any(|n| {
        n.attribute(attribute)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    });
    if !said {
        bail!("Namecheap didn't say it {what}: {}", body.trim());
    }
    Ok(())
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
    fn a_name_server_the_registry_doesnt_know_yet_needs_glue() {
        let mut r = crate::dns::Records::new();
        r.insert(
            ("clusterlean.net.".into(), "NS".into()),
            set(&["ns1.clusterlean.net.", "ns.example.com."]),
        );
        r.insert(
            ("ns1.clusterlean.net.".into(), "A".into()),
            set(&["167.233.186.224"]),
        );
        let now = ["NS1.USECODE.DEV".to_string()];
        assert_eq!(
            own_name_servers("clusterlean.net.", &now, &r),
            [(
                "ns1.clusterlean.net".to_string(),
                vec!["167.233.186.224".to_string()]
            )]
        );
    }

    #[test]
    fn each_registry_is_asked_itself() {
        let list = serde_json::json!({"services": [
            [["com", "net"], ["http://old.example/", "https://rdap.example/v1/"]],
            [["dev"], ["https://dev.example/rdap/"]],
        ]});
        let server = |n| rdap_server(&list, n);
        assert_eq!(
            server("ns1.clusterlean.net").as_deref(),
            Some("https://rdap.example/v1")
        );
        assert_eq!(
            server("usecode.dev").as_deref(),
            Some("https://dev.example/rdap")
        );
        assert_eq!(server("rayafan.ir"), None);
    }

    #[test]
    fn namecheap_has_to_say_it_did_it() {
        let done = r#"<ApiResponse Status="OK"><CommandResponse>
            <DomainDNSSetCustomResult Domain="domain.com" Updated="true" />
            </CommandResponse></ApiResponse>"#;
        assert!(said_so(done, "Updated", "delegated domain.com").is_ok());
        let not = done.replace("true", "false");
        assert!(said_so(&not, "Updated", "delegated domain.com").is_err());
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
