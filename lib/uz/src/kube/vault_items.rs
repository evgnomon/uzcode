// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The organizations' side of `uz kube vault`: the accounts that aren't a
//! person's, and Secrets handed over to
//! [`vault-sync`](super::roles::vault_sync) (#265, #266).
//!
//! uz has an account of its own in the vault, whose login is in the
//! desktop's keyring ([`LOGIN`]). It's in the organizations it was invited
//! to and sees nobody's personal items.

use super::remote::{kubectl, kubectl_stdin};
use super::roles::vault_sync::{self, MANAGED_BY, MANAGER, NAMESPACE, ORGANIZATION, key_problem};
use crate::bitwarden::{
    ACCEPTED, CONFIRMED, Collection, Invite, Item, Login, NewItem, Organization, Session, Vault,
    register,
};
use crate::secret::PasswordStore;
use anyhow::{Context, Result, bail};
use base64::Engine;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Where the keyring has uz's login, with `.<context>`.
pub const LOGIN: &str = "vaultwarden";
/// And its last session.
const SESSION: &str = "vaultwarden-session";
/// What `kubectl apply` keeps a copy of a Secret in, values and all.
const LAST_APPLIED: &str = "kubectl.kubernetes.io/last-applied-configuration";

fn login(context: &str) -> Result<Login> {
    let kept = PasswordStore::Keyring
        .get(&format!("{LOGIN}.{context}"))?
        .with_context(|| {
            format!(
                "the keyring has no login for {context}'s vault: invite an address for uz to an \
                 organization, then `uz kube vault join` with the link"
            )
        })?;
    serde_json::from_slice(&kept).context("the vault's login in the keyring")
}

/// uz's account, logged in. The keyring keeps the session beside the login,
/// so a run of commands logs in once.
pub async fn session(context: &str) -> Result<Session> {
    let login = login(context)?;
    let kept = format!("{SESSION}.{context}");
    if let Ok(Some(saved)) = PasswordStore::Keyring.get(&kept)
        && let Some(session) = Session::resume(&login, &saved).await
    {
        return Ok(session);
    }
    let session = Session::login(&login).await?;
    if let Err(e) = PasswordStore::Keyring.put(&kept, session.save()?.as_bytes()) {
        eprintln!("uz: the vault's session isn't kept, so the next command logs in again: {e:#}");
    }
    Ok(session)
}

pub async fn join(context: &str, sync: bool) -> Result<()> {
    let mut link = String::new();
    std::io::stdin().read_line(&mut link)?;
    let invite = Invite::parse(&link)?;
    let kept = if sync {
        sync_login(context).await
    } else {
        login(context)
    };
    // Invited to two organizations at once, the second link doesn't know
    // yet that the first made the account.
    let there = invite.known || kept.as_ref().is_ok_and(|l| l.email == invite.email);
    let login = if there {
        let login = kept?;
        if login.email != invite.email {
            bail!(
                "the invitation is for {}, not {}",
                invite.email,
                login.email
            );
        }
        login
    } else {
        // Kept before anything needs it: an account whose password is lost
        // can't be made twice.
        let login = register(&invite).await?;
        let kept = if sync {
            keep_sync_login(context, &login).await
        } else {
            PasswordStore::Keyring.put(
                &format!("{LOGIN}.{context}"),
                serde_json::to_string(&login)?.as_bytes(),
            )
        };
        kept.with_context(|| {
            format!(
                "{} is made, but its password couldn't be kept: delete the account and invite \
                 it again",
                login.email
            )
        })?;
        println!("made the account {}", login.email);
        login
    };
    Session::login(&login).await?.accept(&invite).await?;
    println!(
        "{} accepted; whoever invited it confirms it now, and then it can read",
        login.email
    );
    Ok(())
}

async fn sync_login(context: &str) -> Result<Login> {
    let data = secret(context, NAMESPACE, vault_sync::LOGIN)
        .await?
        .with_context(|| format!("no {NAMESPACE}/{} in the cluster", vault_sync::LOGIN))?;
    let values: BTreeMap<String, String> = values(&data)?
        .into_iter()
        .map(|(k, v)| (k, v.to_string()))
        .collect();
    Ok(serde_json::from_value(json!(values))?)
}

/// vault-sync's login, in its own namespace. `create`, so one that's there
/// isn't lost.
async fn keep_sync_login(context: &str, login: &Login) -> Result<()> {
    let manifest = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": vault_sync::LOGIN,
            "namespace": NAMESPACE,
            "labels": {MANAGED_BY: "uz-kube-vault"},
        },
        "stringData": serde_json::to_value(login)?,
    });
    kubectl_stdin(context, &["create", "-f", "-"], &manifest.to_string())
        .await
        .map(|_| ())
}

pub async fn invite(context: &str, organization: &str, email: &str) -> Result<()> {
    let session = session(context).await?;
    let vault = session.vault().await?;
    session
        .invite(vault.organization(organization)?, email)
        .await?;
    println!("invited {email} to {organization}: the link is in its mail");
    Ok(())
}

pub async fn leave(context: &str, organization: &str) -> Result<()> {
    let session = session(context).await?;
    let vault = session.vault().await?;
    let id = &vault.organization(organization)?.id;
    session
        .call(
            reqwest::Method::POST,
            &format!("organizations/{id}/leave"),
            None,
        )
        .await?;
    if session.vault().await?.organization(organization).is_ok() {
        bail!("it still reads {organization}");
    }
    println!("uz's account left {organization}");
    Ok(())
}

pub async fn confirm(context: &str, organization: &str, email: &str) -> Result<()> {
    let session = session(context).await?;
    let vault = session.vault().await?;
    let organization = vault.organization(organization)?;
    let members = session.members(organization).await?;
    let member = members
        .iter()
        .find(|m| m.email.eq_ignore_ascii_case(email))
        .with_context(|| format!("{email} isn't invited to {}", organization.name))?;
    match member.status {
        ACCEPTED => session.confirm(organization, member).await?,
        CONFIRMED => {
            println!("{email} is confirmed already");
            return Ok(());
        }
        _ => bail!("{email} hasn't accepted the invitation yet"),
    }
    println!("confirmed {email} in {}", organization.name);
    Ok(())
}

pub async fn list(context: &str) -> Result<()> {
    let vault = session(context).await?.vault().await?;
    for organization in &vault.organizations {
        println!("{}", organization.name);
        let collections = vault
            .collections
            .iter()
            .filter(|c| c.organization == organization.id);
        for collection in collections {
            println!("  {}", collection.name);
            for item in vault.items_in(collection) {
                let fields: Vec<&str> = item.values.iter().map(|(n, _)| n.as_str()).collect();
                println!("    {}  ({})", item.name, fields.join(", "));
            }
        }
    }
    for what in &vault.unreadable {
        eprintln!("not readable: {what}");
    }
    Ok(())
}

/// The first line of stdin, a value nobody has to see typed.
fn from_stdin() -> Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut line)?;
    let value = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string());
    if value.is_empty() {
        bail!("the new value is the first line of stdin, and there is none");
    }
    Ok(value)
}

pub async fn set(context: &str, organization: &str, place: &str, field: &str) -> Result<()> {
    let value = from_stdin()?;
    let session = session(context).await?;
    let vault = session.vault().await?;
    let organization = vault.organization(organization)?;
    let item = find(&vault, organization, place)?;
    if !item.note {
        bail!("{place} wasn't made by uz: change it in a Bitwarden app");
    }
    let mut values = item.values.clone();
    let (_, there) = values
        .iter_mut()
        .find(|(name, _)| name == field)
        .with_context(|| format!("{place} has no field {field}"))?;
    *there = value;
    let new = NewItem {
        name: &item.name,
        notes: &item.notes,
        values: &values,
    };
    session.change_item(organization, &item.id, &new).await?;
    println!("changed {field} of {place} in {}", organization.name);
    Ok(())
}

/// The one item at `COLLECTION/ITEM`.
fn find<'a>(vault: &'a Vault, organization: &Organization, place: &str) -> Result<&'a Item> {
    let (collection, name) = place
        .split_once('/')
        .context("an item is given as COLLECTION/ITEM")?;
    let collection = vault
        .collection(organization, collection)
        .with_context(|| format!("{} has no collection {collection}", organization.name))?;
    let found: Vec<&Item> = vault
        .items
        .iter()
        .filter(|i| !i.trashed && i.name == name && i.collections.contains(&collection.id))
        .collect();
    match found[..] {
        [one] => Ok(one),
        [] => bail!("{} has no item {place}", organization.name),
        _ => bail!("{} has two items {place}", organization.name),
    }
}

async fn secret(context: &str, namespace: &str, name: &str) -> Result<Option<Value>> {
    let out = kubectl(
        context,
        &[
            "-n",
            namespace,
            "get",
            "secret",
            name,
            "--ignore-not-found",
            "-o",
            "json",
        ],
    )
    .await?;
    if out.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(&out)?))
}

type Values = Vec<(String, Zeroizing<String>)>;

/// A Secret's values, which an item keeps as text.
fn values(secret: &Value) -> Result<Values> {
    let mut found = Values::new();
    for (key, value) in secret["data"].as_object().into_iter().flatten() {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(value.as_str().unwrap_or_default())
            .with_context(|| format!("its key {key}"))?;
        let text = String::from_utf8(raw)
            .map_err(|_| anyhow::anyhow!("its key {key} isn't text, and an item only has text"))?;
        found.push((key.clone(), Zeroizing::new(text)));
    }
    if found.is_empty() {
        bail!("it has no data");
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(found)
}

/// Why a Secret isn't one to hand over.
fn not_ours_to_take(secret: &Value) -> Option<String> {
    let meta = &secret["metadata"];
    if let Some(owner) = meta["ownerReferences"][0]["kind"].as_str() {
        return Some(format!("a {owner} makes it"));
    }
    match meta["labels"][MANAGED_BY].as_str() {
        None => None,
        Some(MANAGER) => Some("vault-sync has it already".into()),
        Some(other) => Some(format!("{other} makes it")),
    }
}

/// The collection for `namespace` in `core`, made when it isn't there, for
/// vault-sync to read.
async fn collection(
    session: &Session,
    vault: &mut Vault,
    organization: &Organization,
    namespace: &str,
) -> Result<Collection> {
    if let Some(found) = vault.collection(organization, namespace) {
        return Ok(found.clone());
    }
    let sync = session
        .members(organization)
        .await?
        .into_iter()
        .find(|m| m.status == CONFIRMED && m.email.starts_with(&format!("{MANAGER}@")))
        .with_context(|| format!("vault-sync isn't a confirmed member of {ORGANIZATION}"))?;
    let made = session
        .make_collection(organization, namespace, &[sync.id])
        .await?;
    println!("made the collection {namespace} in {}", organization.name);
    vault.collections.push(made.clone());
    Ok(made)
}

/// Makes an item, and reads it back from the server: it has to say what it
/// was given before anything counts on it.
pub async fn put(
    session: &Session,
    organization: &Organization,
    collection: &Collection,
    new: &NewItem<'_>,
) -> Result<()> {
    let id = session.make_item(organization, collection, new).await?;
    let vault = session.vault().await?;
    let same = |i: &&Item| i.name == new.name && i.notes == new.notes && i.values == new.values;
    vault
        .items_in(collection)
        .find(|i| i.id == id)
        .filter(same)
        .map(|_| ())
        .with_context(|| format!("the item {} came back different from the vault", new.name))
}

pub async fn take(context: &str, secrets: &[String], reason: &str) -> Result<()> {
    if reason.trim().is_empty() {
        bail!("--reason says why the cluster has it");
    }
    take_as(context, &session(context).await?, secrets, reason).await
}

/// [`take`], as the account logged in to `session`.
pub async fn take_as(
    context: &str,
    session: &Session,
    secrets: &[String],
    reason: &str,
) -> Result<()> {
    let mut vault = session.vault().await?;
    let organization = vault.organization(ORGANIZATION)?.clone();
    for place in secrets {
        take_one(context, session, &mut vault, &organization, place, reason)
            .await
            .with_context(|| place.clone())?;
    }
    Ok(())
}

async fn take_one(
    context: &str,
    session: &Session,
    vault: &mut Vault,
    organization: &Organization,
    place: &str,
    reason: &str,
) -> Result<()> {
    let (namespace, name) = place
        .split_once('/')
        .context("a Secret is given as NAMESPACE/NAME")?;
    let found = secret(context, namespace, name)
        .await?
        .context("there is no such Secret")?;
    if let Some(why) = not_ours_to_take(&found) {
        bail!("{why}");
    }
    let values = values(&found)?;
    if let Some((key, why)) = values
        .iter()
        .find_map(|(k, _)| key_problem(k).map(|why| (k, why)))
    {
        bail!("its key {key}: {why}");
    }
    let collection = collection(session, vault, organization, namespace).await?;
    let existing = vault
        .items_in(&collection)
        .find(|i| i.name == name)
        .map(|i| i.values.clone());
    match existing {
        // A run that stopped before the Secret was marked.
        Some(mut there) => {
            there.sort_by(|a, b| a.0.cmp(&b.0));
            if there != values {
                bail!("the vault has an item of that name that says something else");
            }
        }
        None => {
            let new = NewItem {
                name,
                notes: reason,
                values: &values,
            };
            put(session, organization, &collection, &new).await?;
        }
    }
    // Marked last, and only if nobody changed it meanwhile.
    let version = &found["metadata"]["resourceVersion"];
    let mark = json!({"metadata": {
        "resourceVersion": version,
        "labels": {MANAGED_BY: MANAGER},
        "annotations": {LAST_APPLIED: null},
    }});
    kubectl(
        context,
        &[
            "-n",
            namespace,
            "patch",
            "secret",
            name,
            "--type=merge",
            "-p",
            &mark.to_string(),
        ],
    )
    .await?;
    println!("{place}: in the vault, and vault-sync's from now on");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_something_makes_isnt_handed_over() {
        let by = |labels: Value| json!({"metadata": {"labels": labels}});
        assert_eq!(not_ours_to_take(&by(json!({}))), None);
        assert!(not_ours_to_take(&by(json!({MANAGED_BY: "Helm"}))).is_some());
        assert!(not_ours_to_take(&by(json!({MANAGED_BY: MANAGER}))).is_some());
        let owned = json!({"metadata": {"ownerReferences": [{"kind": "Cluster"}]}});
        assert_eq!(
            not_ours_to_take(&owned).as_deref(),
            Some("a Cluster makes it")
        );
    }

    #[test]
    fn a_secrets_values_are_text() {
        let read = values(&json!({"data": {"b": "Mg==", "a": "MQ=="}})).unwrap();
        let read: Vec<(&str, &str)> = read.iter().map(|(k, v)| (&**k, &***v)).collect();
        assert_eq!(read, [("a", "1"), ("b", "2")]);
        assert!(values(&json!({"data": {"a": "/w=="}})).is_err());
        assert!(values(&json!({})).is_err());
    }
}
