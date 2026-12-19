// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! UpCloud's Managed Object Storage (`/object-storage-2`): an S3 service
//! of the account in one region, its buckets, and its users, each with
//! its own policy and access keys
//! (https://developers.upcloud.com/1.3/21-managed-object-storage/).
//!
//! etcd's snapshots go there (#103): `uz kube snapshot apply` makes the
//! service, a bucket for the cluster and a user that reaches that bucket
//! and nothing else, through these.

use reqwest::Method;
use serde_json::{Value, json};

use crate::{Call, ProviderResult, api_base, auth, call, text};

const PROVIDER: &str = "upcloud";
const API_BASE: &str = "https://api.upcloud.com/1.3";

/// An object storage service.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Service {
    pub uuid: String,
    pub name: String,
    /// `europe-1`: also the region S3 requests are signed for.
    pub region: String,
    /// `running` once it takes requests.
    pub state: String,
    /// The public S3 endpoint's host (`7mf5k.upcloudobjects.com`), once
    /// the service has one.
    pub endpoint: Option<String>,
}

/// A user of a service: its name and its access keys' ids.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct User {
    pub username: String,
    pub access_keys: Vec<String>,
}

/// A new access key: the secret is only ever given out this once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessKey {
    pub id: String,
    pub secret: String,
}

async fn request(
    credentials: &Value,
    method: Method,
    path: &str,
    body: Option<&Value>,
    expect: &[u16],
) -> ProviderResult<Value> {
    let auth = auth(PROVIDER, credentials)?;
    call(Call {
        provider: PROVIDER,
        auth: &auth,
        method,
        url: format!("{}/object-storage-2{path}", api_base(PROVIDER, API_BASE)),
        query: &[("limit", "100")],
        body,
        expect,
    })
    .await
}

fn list(body: &Value) -> Vec<Value> {
    body.as_array().cloned().unwrap_or_default()
}

fn to_service(v: &Value) -> Service {
    let endpoint = v["endpoints"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| e["mode"] == "api" && e["type"] == "public")
        .and_then(|e| e["domain_name"].as_str())
        .map(str::to_string);
    Service {
        uuid: text(&v["uuid"]),
        name: text(&v["name"]),
        region: text(&v["region"]),
        state: text(&v["operational_state"]),
        endpoint,
    }
}

/// The account's service called `name`, if there is one.
pub async fn find_service(credentials: &Value, name: &str) -> ProviderResult<Option<Service>> {
    let body = request(credentials, Method::GET, "", None, &[200]).await?;
    Ok(list(&body).iter().map(to_service).find(|s| s.name == name))
}

/// A service by its uuid.
pub async fn service(credentials: &Value, uuid: &str) -> ProviderResult<Service> {
    let body = request(credentials, Method::GET, &format!("/{uuid}"), None, &[200]).await?;
    Ok(to_service(&body))
}

/// Makes a service called `name` in `region` (`europe-1`), reachable from
/// the internet, protected from being deleted by mistake.
pub async fn create_service(
    credentials: &Value,
    name: &str,
    region: &str,
) -> ProviderResult<Service> {
    let body = json!({
        "name": name,
        "region": region,
        "configured_status": "started",
        "termination_protection": true,
        "networks": [{"name": "public", "type": "public", "family": "IPv4"}],
    });
    let made = request(credentials, Method::POST, "", Some(&body), &[200, 201]).await?;
    Ok(to_service(&made))
}

/// The names of a service's buckets.
pub async fn buckets(credentials: &Value, uuid: &str) -> ProviderResult<Vec<String>> {
    let path = format!("/{uuid}/buckets");
    let body = request(credentials, Method::GET, &path, None, &[200]).await?;
    Ok(list(&body).iter().map(|b| text(&b["name"])).collect())
}

pub async fn create_bucket(credentials: &Value, uuid: &str, name: &str) -> ProviderResult<()> {
    let path = format!("/{uuid}/buckets");
    let body = json!({"name": name});
    request(credentials, Method::POST, &path, Some(&body), &[200, 201]).await?;
    Ok(())
}

/// A service's users, each with its access keys.
pub async fn users(credentials: &Value, uuid: &str) -> ProviderResult<Vec<User>> {
    let path = format!("/{uuid}/users");
    let body = request(credentials, Method::GET, &path, None, &[200]).await?;
    Ok(list(&body)
        .iter()
        .map(|u| User {
            username: text(&u["username"]),
            access_keys: u["access_keys"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|k| text(&k["access_key_id"]))
                .collect(),
        })
        .collect())
}

pub async fn create_user(credentials: &Value, uuid: &str, username: &str) -> ProviderResult<()> {
    let path = format!("/{uuid}/users");
    let body = json!({"username": username});
    request(credentials, Method::POST, &path, Some(&body), &[200, 201]).await?;
    Ok(())
}

/// Gives `username` the inline policy `name` with the IAM `document`,
/// replacing one of that name.
pub async fn put_user_policy(
    credentials: &Value,
    uuid: &str,
    username: &str,
    name: &str,
    document: &Value,
) -> ProviderResult<()> {
    let path = format!("/{uuid}/users/{username}/inline-policies");
    request(
        credentials,
        Method::DELETE,
        &format!("{path}/{name}"),
        None,
        &[200, 204, 404],
    )
    .await?;
    // Inline policies take the document as it is (managed ones want it
    // URL-encoded).
    let body = json!({"name": name, "document": document.to_string()});
    request(credentials, Method::POST, &path, Some(&body), &[200, 201]).await?;
    Ok(())
}

/// A new access key of `username`.
pub async fn create_access_key(
    credentials: &Value,
    uuid: &str,
    username: &str,
) -> ProviderResult<AccessKey> {
    let path = format!("/{uuid}/users/{username}/access-keys");
    let made = request(credentials, Method::POST, &path, None, &[200, 201]).await?;
    Ok(AccessKey {
        id: text(&made["access_key_id"]),
        secret: text(&made["secret_access_key"]),
    })
}

pub async fn delete_access_key(
    credentials: &Value,
    uuid: &str,
    username: &str,
    id: &str,
) -> ProviderResult<()> {
    let path = format!("/{uuid}/users/{username}/access-keys/{id}");
    request(credentials, Method::DELETE, &path, None, &[200, 204, 404]).await?;
    Ok(())
}

/// The IAM policy that lets a user keep snapshots in `bucket` and reach
/// nothing else: list it, and put, get and delete its objects.
pub fn bucket_policy(bucket: &str) -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": format!("arn:aws:s3:::{bucket}"),
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                "Resource": format!("arn:aws:s3:::{bucket}/*"),
            },
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_says_its_public_s3_endpoint() {
        let s = to_service(&json!({
            "uuid": "u", "name": "uzcode-snapshots", "region": "europe-1",
            "operational_state": "running",
            "endpoints": [
                {"domain_name": "x-private.upcloudobjects.com", "mode": "api", "type": "private"},
                {"domain_name": "x-static.upcloudobjects.com", "mode": "static-website", "type": "public"},
                {"domain_name": "x.upcloudobjects.com", "mode": "api", "type": "public"},
            ],
        }));
        assert_eq!(s.endpoint.as_deref(), Some("x.upcloudobjects.com"));
        assert_eq!(s.region, "europe-1");
    }

    #[test]
    fn the_policy_reaches_one_bucket() {
        let p = bucket_policy("core-etcd").to_string();
        assert!(p.contains("arn:aws:s3:::core-etcd/*"), "{p}");
        assert!(!p.contains("\"*\""), "{p}");
    }
}
