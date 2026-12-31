// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz dns delegate`: the name servers the registry delegates a zone to,
//! next to the ones the zone's own NS records name, and changing the
//! delegation at the registrar when they differ.
//!
//! A delegation to a server that doesn't answer for the zone takes the
//! zone off the internet, for as long as resolvers keep it (two days for
//! .com and .net). So nothing changes at the registrar before each of the
//! new servers answered for the zone, and before the registry has the glue
//! of those inside it.

use super::{Fleet, Records, glue, names};
use anyhow::{Context, Result, anyhow, bail};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Names as they compare: lower case, no final dot, sorted.
fn tidy<'a>(names: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    let mut all: Vec<String> = names
        .into_iter()
        .map(|n| n.trim_end_matches('.').to_lowercase())
        .collect();
    all.sort();
    all.dedup();
    all
}

/// The name servers the zone's own NS records name.
fn named(zone: &str, records: &Records) -> Vec<String> {
    records
        .get(&(zone.to_string(), "NS".to_string()))
        .map(|s| tidy(&s.records))
        .unwrap_or_default()
}

/// The SOA question for `zone`, with `id`.
fn soa_query(id: [u8; 2], zone: &str) -> Vec<u8> {
    let mut query = id.to_vec();
    query.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in zone.trim_end_matches('.').split('.') {
        query.push(label.len() as u8);
        query.extend(label.as_bytes());
    }
    query.extend([0, 0, 6, 0, 1]);
    query
}

/// Whether `answer` is an authoritative one with a record in it.
fn authoritative(answer: &[u8]) -> bool {
    answer.len() >= 12
        && answer[2] & 0x84 == 0x84
        && answer[3] & 0x0f == 0
        && u16::from_be_bytes([answer[6], answer[7]]) > 0
}

/// Asks `ip` for `zone`'s SOA: an error unless it answers for the zone.
async fn serves(ip: IpAddr, zone: &str) -> Result<()> {
    let bind: SocketAddr = match ip {
        IpAddr::V4(_) => "0.0.0.0:0".parse()?,
        IpAddr::V6(_) => "[::]:0".parse()?,
    };
    let socket = tokio::net::UdpSocket::bind(bind).await?;
    socket.connect((ip, 53)).await?;
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).map_err(|e| anyhow!("{e}"))?;
    let query = soa_query(id, zone);
    let mut buf = [0u8; 1500];
    for _ in 0..3 {
        socket.send(&query).await?;
        match tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf)).await {
            Ok(Ok(n)) if n >= 12 && buf[..2] == id => {
                if authoritative(&buf[..n]) {
                    return Ok(());
                }
                bail!("{ip} doesn't answer for {zone}");
            }
            Ok(Err(e)) => return Err(e.into()),
            _ => {}
        }
    }
    bail!("{ip} gave no answer in 6s")
}

/// The addresses of the name server `host`: from our own zones when it's
/// in one, as a resolver may still remember that it wasn't there.
async fn addresses(pdns: &super::pdns::Pdns, zones: &[String], host: &str) -> Result<Vec<IpAddr>> {
    let full = format!("{host}.");
    let home = zones
        .iter()
        .filter(|z| full.ends_with(&format!(".{z}")))
        .max_by_key(|z| z.len());
    if let Some(home) = home {
        let records = pdns.records(home).await?.unwrap_or_default();
        return Ok(records
            .get(&(full, "A".to_string()))
            .into_iter()
            .flat_map(|s| &s.records)
            .filter_map(|a| a.parse().ok())
            .collect());
    }
    Ok(tokio::net::lookup_host((host, 53))
        .await
        .with_context(|| format!("looking up {host}"))?
        .map(|a| a.ip())
        .collect())
}

/// `uz dns delegate [ZONE...] [--apply]`: false while a zone differs.
pub async fn delegate(context: &str, only: &[String], apply: bool) -> Result<bool> {
    let fleet = Fleet::connect(context).await?;
    let pdns = fleet
        .up()
        .next()
        .ok_or_else(|| anyhow!("no name server answers: {}", fleet.down().join("; ")))?;
    let all = pdns.zones().await?;
    let zones: Vec<String> = match only.is_empty() {
        true => all.clone(),
        false => only.iter().map(|z| names::zone(z)).collect::<Result<_>>()?,
    };
    let client = glue::client()?;
    let mut ok = true;
    for zone in &zones {
        let done = one(&client, pdns, &all, zone, apply).await;
        ok &= done.unwrap_or_else(|e| {
            eprintln!("{}: {e:#}", zone.trim_end_matches('.'));
            false
        });
    }
    Ok(ok)
}

async fn one(
    client: &reqwest::Client,
    pdns: &super::pdns::Pdns,
    all: &[String],
    zone: &str,
    apply: bool,
) -> Result<bool> {
    let bare = zone.trim_end_matches('.');
    let records = pdns
        .records(zone)
        .await?
        .ok_or_else(|| anyhow!("{} has no such zone", pdns.name))?;
    let ours = named(zone, &records);
    if ours.is_empty() {
        bail!("the zone has no NS records");
    }
    let Some(domain) = glue::rdap(client, "domain", bare).await? else {
        bail!(
            "its registry has no RDAP, so what it's delegated to isn't checked; its NS records \
             say {}",
            ours.join(", ")
        );
    };
    let now = tidy(&glue::delegation(&domain));
    if now == ours {
        println!("{bare}: delegated to {}", ours.join(", "));
        return Ok(true);
    }
    let registrar = glue::registrar(&domain).unwrap_or_else(|| "an unknown registrar".into());
    println!(
        "{bare}: the registry says {}, its NS records {}  differs",
        now.join(", "),
        ours.join(", ")
    );
    if !apply {
        println!("  `uz dns delegate {bare} --apply` puts the NS records' at {registrar}");
        return Ok(false);
    }
    if !registrar.to_lowercase().contains("namecheap") {
        bail!("it's at {registrar}: uz changes delegations at Namecheap only so far");
    }
    if ours.len() < 2 {
        bail!("a zone wants two name servers at least");
    }
    for host in &ours {
        let ips = addresses(pdns, all, host).await?;
        if ips.is_empty() {
            bail!("{host} has no address");
        }
        for ip in &ips {
            serves(*ip, zone).await.with_context(|| host.clone())?;
        }
        if host.ends_with(&format!(".{bare}")) {
            let glue = glue::registry_glue(client, host).await?;
            if !ips.iter().all(|ip| glue.contains(&ip.to_string())) {
                bail!(
                    "the registry doesn't have {host}'s address yet: `uz dns glue {bare} --apply` \
                     first"
                );
            }
        }
    }
    let nc = glue::Namecheap::connect(client).await?;
    nc.delegate(bare, &ours).await?;
    println!("  delegated at Namecheap to {}", ours.join(", "));
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::pdns::RRset;

    #[test]
    fn the_registry_and_the_zone_compare_however_they_are_written() {
        let registry = [
            "NS2.CLUSTERLEAN.NET".to_string(),
            "ns1.clusterlean.net".into(),
        ];
        let mut records = Records::new();
        records.insert(
            ("example.com.".into(), "NS".into()),
            RRset {
                ttl: 3600,
                records: vec!["ns1.clusterlean.net.".into(), "ns2.clusterlean.net.".into()],
            },
        );
        assert_eq!(tidy(&registry), named("example.com.", &records));
        assert!(named("example.org.", &records).is_empty());
    }

    #[test]
    fn the_soa_question_has_the_zones_labels() {
        let q = soa_query([1, 2], "a.example.");
        assert_eq!(&q[..2], [1, 2]);
        assert_eq!(&q[12..], b"\x01a\x07example\0\0\x06\0\x01");
    }

    #[test]
    fn only_an_authoritative_answer_counts() {
        let mut a = [0u8; 12];
        (a[2], a[7]) = (0x84, 1);
        assert!(authoritative(&a));
        // Refused, as by a server without the zone.
        assert!(!authoritative(&[0, 0, 0x80, 5, 0, 1, 0, 0, 0, 0, 0, 0]));
        // From a cache.
        a[2] = 0x80;
        assert!(!authoritative(&a));
        assert!(!authoritative(&a[..5]));
    }
}
