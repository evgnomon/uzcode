// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! UpCloud's Managed Object Storage (`/object-storage-2`): an S3 service
//! of the account in one region, its buckets, and its users, each with
//! its own policy and access keys
//! (https://developers.upcloud.com/1.3/21-managed-object-storage/).
//!
//! etcd's snapshots go there (#103): `uz kube snapshot apply` makes the
//! service, a bucket for the cluster and its users through these: the
//! controllers', which only puts snapshots there, a read key for restores,
//! and one that sets the bucket's versioning and lifecycle up (#157).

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

/// The IAM policy of the controllers' user (#157): it puts snapshots in
/// `bucket` and lists them (k3s checks the bucket is there, which takes
/// `s3:ListBucket`, and lists it to know what's in it), and can never read
/// or delete one, nor change what the bucket keeps. Whoever has its key
/// can add to the bucket and no more; what it writes over stays as an
/// older version (see [`setup_policy`]).
pub fn writer_policy(bucket: &str) -> Value {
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
                "Action": ["s3:PutObject"],
                "Resource": format!("arn:aws:s3:::{bucket}/*"),
            },
            {
                "Effect": "Deny",
                "Action": [
                    "s3:GetObject*",
                    "s3:DeleteObject*",
                    "s3:PutObjectRetention",
                    "s3:PutObjectLegalHold",
                    "s3:BypassGovernanceRetention",
                ],
                "Resource": format!("arn:aws:s3:::{bucket}/*"),
            },
            {
                "Effect": "Deny",
                "Action": ["s3:DeleteBucket*", "s3:PutBucket*", "s3:PutLifecycleConfiguration"],
                "Resource": format!("arn:aws:s3:::{bucket}"),
            },
        ],
    })
}

/// The IAM policy of the read key, which a restore takes and only the
/// recovery kit keeps (#156, #157): list `bucket` and read its objects,
/// older versions too, and see what the bucket keeps. It can't delete or
/// write.
pub fn reader_policy(bucket: &str) -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:ListBucket",
                    "s3:ListBucketVersions",
                    "s3:GetBucketLocation",
                    "s3:GetBucketVersioning",
                    "s3:GetLifecycleConfiguration",
                ],
                "Resource": format!("arn:aws:s3:::{bucket}"),
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                "Resource": format!("arn:aws:s3:::{bucket}/*"),
            },
            {
                "Effect": "Deny",
                "Action": ["s3:DeleteObject*", "s3:PutObject*", "s3:BypassGovernanceRetention"],
                "Resource": format!("arn:aws:s3:::{bucket}/*"),
            },
        ],
    })
}

/// The IAM policy of the user `uz kube snapshot apply` sets the bucket up
/// with: it turns versioning on and sets how long `bucket` keeps its
/// versions. Its keys live for one run of apply and are deleted after,
/// since a short lifecycle could empty the bucket.
pub fn setup_policy(bucket: &str) -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:GetBucketLocation",
                    "s3:GetBucketVersioning",
                    "s3:PutBucketVersioning",
                    "s3:GetLifecycleConfiguration",
                    "s3:PutLifecycleConfiguration",
                ],
                "Resource": format!("arn:aws:s3:::{bucket}"),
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

    /// The actions a policy allows and denies on `resource`.
    fn actions(policy: &Value, effect: &str, resource: &str) -> Vec<String> {
        policy["Statement"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["Effect"] == effect && s["Resource"] == resource)
            .flat_map(|s| s["Action"].as_array().unwrap().clone())
            .map(|a| a.as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn the_controllers_put_and_never_get_or_delete() {
        let p = writer_policy("core-etcd");
        let objects = "arn:aws:s3:::core-etcd/*";
        assert_eq!(actions(&p, "Allow", objects), ["s3:PutObject"]);
        let denied = actions(&p, "Deny", objects);
        assert!(denied.contains(&"s3:GetObject*".to_string()), "{denied:?}");
        assert!(
            denied.contains(&"s3:DeleteObject*".to_string()),
            "{denied:?}"
        );
        let bucket = actions(&p, "Deny", "arn:aws:s3:::core-etcd");
        assert!(bucket.contains(&"s3:PutLifecycleConfiguration".to_string()));
        assert!(!p.to_string().contains("\"*\""), "{p}");
    }

    #[test]
    fn the_read_key_reads_and_nothing_more() {
        let p = reader_policy("core-etcd");
        let objects = "arn:aws:s3:::core-etcd/*";
        assert_eq!(
            actions(&p, "Allow", objects),
            ["s3:GetObject", "s3:GetObjectVersion"]
        );
        assert!(actions(&p, "Deny", objects).contains(&"s3:DeleteObject*".to_string()));
        let setup = setup_policy("core-etcd").to_string();
        assert!(!setup.contains("Object\""), "{setup}");
    }
}
