// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Stripe's API, called directly, for the [`iam`](super::roles::iam) role:
//! the membership's price and the webhook endpoint IAM's billing takes
//! Stripe's events at (#174), so a Stripe account needs nothing made by
//! hand but its secret key.

use anyhow::{Context, Result, anyhow, bail};
use reqwest::Method;
use serde_json::Value;

use super::cloudflare::{client, send};

const API: &str = "https://api.stripe.com/v1";
pub const HINT: &str = "set STRIPE_SECRET_KEY (sk_test_... for Stripe's sandbox), or \
                        `stripe.secret_key` in the default `uz secret` store";
/// Where the key is in the default `uz secret` store, when the
/// environment doesn't have it.
pub const VAULT_FIELD: &str = "stripe.secret_key";
/// The events IAM's billing reads (lib/iam/src/server/billing.rs).
pub const EVENTS: [&str; 4] = [
    "checkout.session.completed",
    "customer.subscription.created",
    "customer.subscription.updated",
    "customer.subscription.deleted",
];
/// The membership's price, found again by this on the next run.
pub const PRICE_LOOKUP_KEY: &str = "clusterlean-membership-monthly";
/// €10 a month, per person (ADR-0003).
const PRICE_CENTS: &str = "1000";
const CURRENCY: &str = "eur";
const PRODUCT: &str = "Clusterlean membership";

/// The webhook endpoint IAM takes events at, and what it signs them with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Webhook {
    pub id: String,
    pub secret: String,
}

pub struct Stripe {
    key: String,
}

impl Stripe {
    pub fn new(key: &str) -> Stripe {
        Stripe {
            key: key.trim().to_string(),
        }
    }

    /// The key from `STRIPE_SECRET_KEY`, else from [`VAULT_FIELD`] in the
    /// default store when it opens with nobody there; `None` without one.
    pub fn from_env() -> Result<Option<Stripe>> {
        if let Some(key) = std::env::var("STRIPE_SECRET_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty())
        {
            return Ok(Some(Stripe::new(&key)));
        }
        let Ok(store) = crate::secret::Store::open("") else {
            return Ok(None);
        };
        if !store.secret_file.is_file() || !store.unattended().unwrap_or(false) {
            return Ok(None);
        }
        let all = store
            .get()
            .map_err(|e| anyhow!("the default store can't be read: {e:#}"))?;
        Ok(crate::secret::field(&all, VAULT_FIELD)
            .and_then(Value::as_str)
            .filter(|k| !k.trim().is_empty())
            .map(Stripe::new))
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    /// Whether it's a key of Stripe's sandbox, where nobody pays.
    pub fn test_mode(&self) -> bool {
        self.key.contains("_test_")
    }

    async fn call(&self, method: Method, path: &str, params: &[(&str, &str)]) -> Result<Value> {
        let what = format!("Stripe {method} {path}");
        // A create tried again is still one create.
        let idempotency = crate::password::generate(
            32,
            crate::password::Charset {
                letters: true,
                digits: true,
                symbols: false,
            },
        )?;
        let reply = send(&what, || {
            let req = client()
                .request(method.clone(), format!("{API}{path}"))
                .bearer_auth(&self.key);
            if method == Method::GET {
                req.query(params)
            } else {
                req.header("Idempotency-Key", &idempotency).form(params)
            }
        })
        .await?;
        let status = reply.status();
        let json: Value = reply.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            let why = json["error"]["message"].as_str().unwrap_or_default();
            bail!("{what}: HTTP {status} {why}");
        }
        Ok(json)
    }

    /// The membership's price: the one made before, found by its lookup
    /// key, else a new one.
    pub async fn price(&self) -> Result<String> {
        let found = self
            .call(
                Method::GET,
                "/prices",
                &[("lookup_keys[]", PRICE_LOOKUP_KEY), ("active", "true")],
            )
            .await?;
        if let Some(id) = found["data"][0]["id"].as_str() {
            return Ok(id.to_string());
        }
        let made = self
            .call(
                Method::POST,
                "/prices",
                &[
                    ("currency", CURRENCY),
                    ("unit_amount", PRICE_CENTS),
                    ("recurring[interval]", "month"),
                    ("product_data[name]", PRODUCT),
                    ("lookup_key", PRICE_LOOKUP_KEY),
                ],
            )
            .await?;
        made["id"]
            .as_str()
            .map(str::to_string)
            .context("Stripe made a price without an id")
    }

    /// The webhook endpoint at `url`: `known` when it's still there,
    /// sending the right events; else a new one. One at `url` whose
    /// secret isn't known can't be used: it goes, and a new one takes its
    /// place. Whether it's new comes along.
    pub async fn webhook(&self, url: &str, known: Option<&Webhook>) -> Result<(Webhook, bool)> {
        let all = self
            .call(Method::GET, "/webhook_endpoints", &[("limit", "100")])
            .await?;
        let ours: Vec<&Value> = all["data"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| e["url"].as_str() == Some(url))
            .collect();
        let mut kept = None;
        for endpoint in ours {
            let id = endpoint["id"].as_str().unwrap_or_default();
            match known.filter(|k| k.id == id) {
                Some(known) if kept.is_none() => {
                    if !sends_all(endpoint) {
                        let mut params: Vec<(&str, &str)> =
                            EVENTS.iter().map(|e| ("enabled_events[]", *e)).collect();
                        params.push(("disabled", "false"));
                        self.call(Method::POST, &format!("/webhook_endpoints/{id}"), &params)
                            .await?;
                    }
                    kept = Some(known.clone());
                }
                _ => {
                    self.call(Method::DELETE, &format!("/webhook_endpoints/{id}"), &[])
                        .await?;
                }
            }
        }
        if let Some(kept) = kept {
            return Ok((kept, false));
        }
        let mut params: Vec<(&str, &str)> =
            EVENTS.iter().map(|e| ("enabled_events[]", *e)).collect();
        params.push(("url", url));
        params.push(("description", "iam.clusterlean.com: membership payments"));
        let made = self
            .call(Method::POST, "/webhook_endpoints", &params)
            .await?;
        let webhook = Webhook {
            id: made["id"].as_str().unwrap_or_default().to_string(),
            secret: made["secret"].as_str().unwrap_or_default().to_string(),
        };
        if webhook.id.is_empty() || webhook.secret.is_empty() {
            bail!("Stripe made a webhook endpoint without an id or a secret");
        }
        Ok((webhook, true))
    }
}

/// Whether a webhook endpoint is on and sends every event IAM reads.
fn sends_all(endpoint: &Value) -> bool {
    let enabled: Vec<&str> = endpoint["enabled_events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    endpoint["status"].as_str() != Some("disabled")
        && (enabled.contains(&"*") || EVENTS.iter().all(|e| enabled.contains(e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_endpoint_has_to_send_every_event() {
        let all = json!({"status": "enabled", "enabled_events": EVENTS});
        assert!(sends_all(&all));
        assert!(sends_all(
            &json!({"status": "enabled", "enabled_events": ["*"]})
        ));
        let some = json!({"status": "enabled", "enabled_events": ["checkout.session.completed"]});
        assert!(!sends_all(&some));
        let off = json!({"status": "disabled", "enabled_events": EVENTS});
        assert!(!sends_all(&off));
    }

    #[test]
    fn a_test_key_is_the_sandbox() {
        assert!(Stripe::new("sk_test_abc").test_mode());
        assert!(Stripe::new("rk_test_abc").test_mode());
        assert!(!Stripe::new("sk_live_abc").test_mode());
    }
}
