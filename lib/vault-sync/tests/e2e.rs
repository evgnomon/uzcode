// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! vault-sync from an invitation to a restarted pod, on a throwaway vault
//! and cluster: `make -C lib/vault-sync e2e` starts them and runs this. The
//! change is made with Bitwarden's own command line, so what's written here
//! is what the apps read, and the other way around.

use base64::Engine;
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{Namespace, Secret};
use kube::Client;
use kube::api::{Api, ListParams, ObjectMeta, Patch, PatchParams, PostParams};
use reqwest::Method;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;
use uz::bitwarden::{Invite, Login, Session, register, register_with};
use uz::kube::roles::vault_sync::{MANAGED_BY, MANAGER, OPT_IN, PENDING};
use uz::kube::vault_items::take_as;
use vault_sync::round::round;

const OWNER: &str = "owner@owner.test";

/// The link of the newest invitation mailed to `email`.
async fn invitation(mail: &str, email: &str) -> Invite {
    for _ in 0..30 {
        let found: Value = reqwest::Client::new()
            .get(format!("{mail}/api/v1/search"))
            .query(&[("query", format!("to:{email} subject:join"))])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if let Some(id) = found["messages"][0]["ID"].as_str() {
            let message: Value = reqwest::get(format!("{mail}/api/v1/message/{id}"))
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let text = message["Text"].as_str().unwrap();
            let link = text
                .split_whitespace()
                .find(|w| w.contains("/#/accept-organization/"))
                .expect("a link in the invitation");
            return Invite::parse(link).unwrap();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("no invitation for {email}");
}

/// Invites `email` to `core` as the owner, makes the account and confirms it.
async fn member(owner: &Session, mail: &str, email: &str, admin: bool) -> Session {
    let vault = owner.vault().await.unwrap();
    let core = vault.organization("core").unwrap();
    owner.invite(core, email).await.unwrap();
    let invite = invitation(mail, email).await;
    let login = register(&invite).await.unwrap();
    let session = Session::login(&login).await.unwrap();
    session.accept(&invite).await.unwrap();
    // Not confirmed, it reads nothing.
    assert!(session.vault().await.unwrap().organizations.is_empty());
    let members = owner.members(core).await.unwrap();
    let new = members.iter().find(|m| m.email == email).unwrap();
    owner.confirm(core, new).await.unwrap();
    if admin {
        let path = format!("organizations/{}/users/{}", core.id, new.id);
        let body = json!({"type": 1, "collections": [], "groups": [], "permissions": {}});
        owner.call(Method::PUT, &path, Some(body)).await.unwrap();
    }
    session
}

fn bw(dir: &std::path::Path, args: &[&str], input: Option<&str>, env: &[(&str, &str)]) -> String {
    let mut child = Command::new("bw")
        .args(args)
        .env("BITWARDENCLI_APPDATA_DIR", dir)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Bitwarden's command line, bw");
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all(input.unwrap_or_default().as_bytes())
        .unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "bw {}: {}",
        args[0],
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn secret(ns: &str, name: &str, data: &[(&str, &str)]) -> Secret {
    Secret {
        metadata: ObjectMeta {
            name: Some(name.into()),
            namespace: Some(ns.into()),
            ..Default::default()
        },
        string_data: Some(
            data.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        ),
        ..Default::default()
    }
}

async fn read(client: &Client, ns: &str, name: &str) -> (Secret, BTreeMap<String, String>) {
    let s = Api::<Secret>::namespaced(client.clone(), ns)
        .get(name)
        .await
        .unwrap();
    let data = s
        .data
        .iter()
        .flatten()
        .map(|(k, v)| (k.clone(), String::from_utf8(v.0.clone()).unwrap()))
        .collect();
    (s, data)
}

async fn restarts(client: &Client) -> Vec<Option<String>> {
    Api::<Deployment>::namespaced(client.clone(), "app")
        .list(&ListParams::default())
        .await
        .unwrap()
        .into_iter()
        .map(|d| {
            let annotations = d.spec?.template.metadata?.annotations?;
            annotations.get("uzcode.ai/vault-sync-restart").cloned()
        })
        .collect()
}

#[tokio::test]
#[ignore = "needs a throwaway vault and cluster: make -C lib/vault-sync e2e"]
async fn a_password_changed_in_the_app_reaches_the_pods() {
    let server = std::env::var("E2E_VAULT").unwrap();
    let mail = std::env::var("E2E_MAIL").unwrap();
    let client = {
        let _ = rustls_graviola::default_provider().install_default();
        Client::try_default().await.unwrap()
    };

    // The owner, and the organization.
    let token = reqwest::Client::new()
        .post(format!(
            "{server}/identity/accounts/register/send-verification-email"
        ))
        .header("accept", "application/json")
        .json(&json!({"email": OWNER, "name": "Owner"}))
        .send()
        .await
        .unwrap()
        .json::<String>()
        .await
        .unwrap();
    let login: Login = register_with(&server, OWNER, json!({"emailVerificationToken": token}))
        .await
        .unwrap();
    let owner = Session::login(&login).await.unwrap();
    owner.make_organization("core", OWNER).await.unwrap();
    owner.make_organization("Clusterlean", OWNER).await.unwrap();
    let sync = member(&owner, &mail, "vault-sync@owner.test", false).await;
    let uz = member(&owner, &mail, "uz@owner.test", true).await;

    // Two namespaces, one of which takes Secrets; an app with a Secret
    // from before, and one that uses none.
    for (name, labels) in [("app", Some((OPT_IN, "true"))), ("closed", None)] {
        let ns = Namespace {
            metadata: ObjectMeta {
                name: Some(name.into()),
                labels: labels.map(|(k, v)| BTreeMap::from([(k.into(), v.into())])),
                ..Default::default()
            },
            ..Default::default()
        };
        Api::<Namespace>::all(client.clone())
            .create(&PostParams::default(), &ns)
            .await
            .unwrap();
    }
    let secrets = Api::<Secret>::namespaced(client.clone(), "app");
    let old = [("SMTP_USER", "no-reply@app.test"), ("SMTP_PASS", "old")];
    for s in [
        secret("app", "smtp", &old),
        secret("app", "theirs", &[("KEY", "theirs")]),
    ] {
        secrets.create(&PostParams::default(), &s).await.unwrap();
    }
    let deployments = Api::<Deployment>::namespaced(client.clone(), "app");
    for (name, from) in [
        ("backend", json!([{"secretRef": {"name": "smtp"}}])),
        ("other", json!([])),
    ] {
        let d = serde_json::from_value(json!({
            "metadata": {"name": name},
            "spec": {
                "replicas": 0,
                "selector": {"matchLabels": {"app": name}},
                "template": {
                    "metadata": {"labels": {"app": name}},
                    "spec": {"containers": [{"name": "a", "image": "x", "envFrom": from}]},
                },
            },
        }))
        .unwrap();
        deployments
            .create(&PostParams::default(), &d)
            .await
            .unwrap();
    }

    // Handed over: the item says what the Secret does, and nothing restarts.
    let context = "default";
    take_as(context, &uz, &["app/smtp".into()], "the app's mail")
        .await
        .unwrap();
    let vault = sync.vault().await.unwrap();
    assert_eq!(vault.items.len(), 1);
    assert_eq!(vault.items[0].notes, "the app's mail");
    let report = round(&client, &vault).await.unwrap();
    assert_eq!((report.synced, report.problems.len()), (1, 0));
    assert!(report.done.is_empty());
    assert_eq!(restarts(&client).await, [None, None]);
    // Again is refused, and so is the login of an organization it isn't in.
    assert!(
        take_as(context, &uz, &["app/smtp".into()], "again")
            .await
            .is_err()
    );
    assert!(vault.organization("Clusterlean").is_err());

    // It only reads.
    let id = &vault.items[0].id;
    let refused = sync
        .call(Method::PUT, &format!("ciphers/{id}/delete"), None)
        .await;
    assert!(refused.is_err(), "vault-sync can delete an item");

    // The password is changed with Bitwarden's own client.
    let dir = tempfile::tempdir().unwrap();
    let password = [("BW_PASSWORD", login.password.as_str())];
    bw(dir.path(), &["config", "server", &server], None, &[]);
    let key = bw(
        dir.path(),
        &["login", OWNER, "--passwordenv", "BW_PASSWORD", "--raw"],
        None,
        &password,
    );
    let unlocked = [("BW_SESSION", key.as_str())];
    let mut item: Value =
        serde_json::from_str(&bw(dir.path(), &["get", "item", id], None, &unlocked)).unwrap();
    assert_eq!(item["name"], "smtp");
    let field = item["fields"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|f| f["name"] == "SMTP_PASS")
        .unwrap();
    assert_eq!(field["value"], "old");
    field["value"] = json!("new");
    let edited = base64::engine::general_purpose::STANDARD.encode(item.to_string());
    bw(dir.path(), &["edit", "item", id], Some(&edited), &unlocked);

    let vault = sync.vault().await.unwrap();
    let report = round(&client, &vault).await.unwrap();
    assert_eq!(report.done.len(), 1, "{:?}", report.problems);
    assert!(report.done[0].contains("deployment/backend"));
    let (s, data) = read(&client, "app", "smtp").await;
    assert_eq!(data["SMTP_PASS"], "new");
    assert_eq!(data["SMTP_USER"], "no-reply@app.test");
    assert!(
        !s.metadata
            .annotations
            .unwrap_or_default()
            .contains_key(PENDING)
    );
    let now = restarts(&client).await;
    assert!(now[0].is_some() && now[1].is_none(), "{now:?}");
    // A second round has nothing to do.
    let report = round(&client, &vault).await.unwrap();
    assert!(report.done.is_empty());
    assert_eq!(restarts(&client).await, now);

    // A round that stopped before the restart is finished by the next.
    let pending = json!({"metadata": {"annotations": {PENDING: "true"}}});
    secrets
        .patch("smtp", &PatchParams::default(), &Patch::Merge(pending))
        .await
        .unwrap();
    let report = round(&client, &vault).await.unwrap();
    assert!(report.done[0].contains("deployment/backend"));

    // Somebody's own Secret, and a namespace that didn't opt in.
    let all = uz.vault().await.unwrap();
    let core = all.organization("core").unwrap();
    let app = all.collection(core, "app").unwrap();
    let new = |name| uz::bitwarden::NewItem {
        name,
        notes: "",
        values: &[],
    };
    let values = [("KEY".to_string(), "ours".to_string().into())];
    let theirs = uz::bitwarden::NewItem {
        values: &values,
        ..new("theirs")
    };
    uz.make_item(core, app, &theirs).await.unwrap();
    let readers: Vec<String> = uz
        .members(core)
        .await
        .unwrap()
        .into_iter()
        .filter(|m| m.email.starts_with("vault-sync@"))
        .map(|m| m.id)
        .collect();
    let closed = uz.make_collection(core, "closed", &readers).await.unwrap();
    uz.make_item(core, &closed, &theirs).await.unwrap();
    let report = round(&client, &sync.vault().await.unwrap()).await.unwrap();
    assert!(report.done.is_empty());
    assert_eq!(report.problems.len(), 2, "{:?}", report.problems);
    assert_eq!(read(&client, "app", "theirs").await.1["KEY"], "theirs");

    // A deleted item leaves its Secret.
    uz.call(Method::PUT, &format!("ciphers/{id}/delete"), None)
        .await
        .unwrap();
    let report = round(&client, &sync.vault().await.unwrap()).await.unwrap();
    assert!(report.problems.iter().any(|p| p.contains("app/smtp")));
    let (s, data) = read(&client, "app", "smtp").await;
    assert_eq!(data["SMTP_PASS"], "new");
    assert_eq!(s.metadata.labels.unwrap()[MANAGED_BY], MANAGER);
}
