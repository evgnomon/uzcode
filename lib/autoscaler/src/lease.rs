// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Leader election with a Lease (coordination.k8s.io/v1): the copy whose
//! name is on the Lease, renewed within its duration, is the one that
//! acts. A copy takes it over once it's expired. Every write carries the
//! resourceVersion it read, so two copies racing for it can't both win.

use anyhow::Result;
use k8s_openapi::api::coordination::v1::Lease as KubeLease;
use kube::api::{Api, PostParams};
use serde_json::{Value, json};

/// How long a Lease holds without being renewed.
pub const DURATION_SECS: i64 = 30;
/// How often the holder renews it, and the others look.
pub const RENEW_SECS: u64 = 5;

pub struct Lease {
    api: Api<KubeLease>,
    namespace: String,
    name: String,
    identity: String,
}

/// The HTTP status of an API error.
pub fn status(e: &kube::Error) -> Option<u16> {
    match e {
        kube::Error::Api(s) => Some(s.code),
        _ => None,
    }
}

fn now_text(now: chrono::DateTime<chrono::Utc>) -> String {
    now.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// Whether the Lease in `spec` lets `identity` take it at `now` (seconds),
/// and whether that's a change of holder.
pub fn may_take(spec: &Value, identity: &str, now: i64) -> (bool, bool) {
    let holder = spec["holderIdentity"].as_str().unwrap_or_default();
    let duration = spec["leaseDurationSeconds"]
        .as_i64()
        .unwrap_or(DURATION_SECS);
    let renewed = spec["renewTime"]
        .as_str()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.timestamp());
    let expired = renewed.is_none_or(|r| r + duration < now);
    let ours = holder == identity;
    (ours || holder.is_empty() || expired, !ours)
}

impl Lease {
    pub fn new(client: kube::Client, namespace: &str, name: &str, identity: &str) -> Lease {
        Lease {
            api: Api::namespaced(client, namespace),
            namespace: namespace.into(),
            name: name.into(),
            identity: identity.into(),
        }
    }

    /// Takes or renews the Lease; whether this copy holds it now.
    pub async fn hold(&self) -> Result<bool> {
        let now = chrono::Utc::now();
        let stamp = now_text(now);
        let Some(lease) = self.api.get_opt(&self.name).await? else {
            let lease: KubeLease = serde_json::from_value(json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": self.name, "namespace": self.namespace},
                "spec": {
                    "holderIdentity": self.identity,
                    "leaseDurationSeconds": DURATION_SECS,
                    "acquireTime": stamp,
                    "renewTime": stamp,
                    "leaseTransitions": 0,
                },
            }))?;
            return match self.api.create(&PostParams::default(), &lease).await {
                Ok(_) => Ok(true),
                Err(e) if status(&e) == Some(409) => Ok(false),
                Err(e) => Err(e.into()),
            };
        };
        let mut v = serde_json::to_value(&lease)?;
        let (take, change) = may_take(&v["spec"], &self.identity, now.timestamp());
        if !take {
            return Ok(false);
        }
        let spec = &mut v["spec"];
        if change {
            spec["acquireTime"] = json!(stamp);
            spec["leaseTransitions"] = json!(spec["leaseTransitions"].as_i64().unwrap_or(0) + 1);
        }
        spec["holderIdentity"] = json!(self.identity);
        spec["renewTime"] = json!(stamp);
        spec["leaseDurationSeconds"] = json!(DURATION_SECS);
        let lease: KubeLease = serde_json::from_value(v)?;
        match self
            .api
            .replace(&self.name, &PostParams::default(), &lease)
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if status(&e) == Some(409) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Gives the Lease up, if this copy holds it, so another takes over at
    /// once rather than after it expires.
    pub async fn release(&self) -> Result<()> {
        let Some(lease) = self.api.get_opt(&self.name).await? else {
            return Ok(());
        };
        let mut v = serde_json::to_value(&lease)?;
        if v["spec"]["holderIdentity"] != self.identity.as_str() {
            return Ok(());
        }
        v["spec"]["holderIdentity"] = Value::Null;
        let lease: KubeLease = serde_json::from_value(v)?;
        self.api
            .replace(&self.name, &PostParams::default(), &lease)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lease_is_taken_when_free_expired_or_ours() {
        let at = |secs: i64| {
            chrono::DateTime::from_timestamp(secs, 0)
                .unwrap()
                .to_rfc3339()
        };
        let spec =
            json!({"holderIdentity": "a", "leaseDurationSeconds": 30, "renewTime": at(1000)});
        assert_eq!(may_take(&spec, "a", 1010), (true, false));
        assert_eq!(may_take(&spec, "b", 1010), (false, true));
        assert_eq!(may_take(&spec, "b", 1031), (true, true));
        assert_eq!(may_take(&json!({}), "b", 1010), (true, true));
    }
}
