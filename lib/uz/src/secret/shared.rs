// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The stores in the password vault (#266, #267): what uz and your
//! colleagues use, in the vault's organization [`ORGANIZATION`] instead of
//! files in the config repository.
//!
//! A store is a collection there, the default one [`DEFAULT`], and each of
//! its top-level keys an item. What's nested in a key is the item's fields,
//! named by their path with `/` between (`core/access_key`); a key that is
//! just a value has it in the field [`SCALAR`]. So a store reads the same
//! wherever it is, and `mail.clusterlean` is still found at
//! `mail.clusterlean`.
//!
//! It's on where `--secrets-vault` (`UZ_SECRETS_VAULT`, `secrets_vault:`
//! under `uz:`) names the kubeconfig context whose vault it is. uz reads it
//! with its own account ([`vault_items`]), whose login is in the desktop's
//! keyring, so nobody has to be there.
//!
//! [`vault_items`]: crate::kube::vault_items

use crate::bitwarden::{NewItem, Session, Vault};
use crate::kube::vault_items;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Map, Value, json};
use std::future::Future;
use std::sync::Mutex;
use zeroize::Zeroizing;

/// The organization in the vault that people, and uz for them, use.
pub const ORGANIZATION: &str = "Clusterlean";
/// The collection of the default store.
pub const DEFAULT: &str = "uz";
/// The field of a key that has one value and nothing nested.
const SCALAR: &str = "value";

/// Every store there, by collection, read once in a run.
static READ: Mutex<Option<Map<String, Value>>> = Mutex::new(None);

/// The context whose vault has the stores, `None` when they are files only.
pub fn context() -> Option<String> {
    // The tests leave the desktop's keyring, and the vault, alone.
    if cfg!(test) {
        return None;
    }
    crate::flag::value(None, "--secrets-vault")
}

/// The collection of the store `name`.
pub fn collection(name: &str) -> &str {
    if name.is_empty() { DEFAULT } else { name }
}

/// Runs `work` to its end from code that may be inside a runtime or not.
fn wait<T: Send>(work: impl Future<Output = Result<T>> + Send) -> Result<T> {
    std::thread::scope(|s| {
        s.spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(work)
        })
        .join()
        .map_err(|_| anyhow!("reading the vault failed"))?
    })
}

type Fields = Vec<(String, Zeroizing<String>)>;

/// A key's value as an item's fields.
fn flatten(value: &Value) -> Result<Fields> {
    fn walk(value: &Value, path: &str, out: &mut Fields) -> Result<()> {
        let Value::Object(map) = value else {
            if value.is_array() {
                bail!("{path} is a list, which an item has no field for");
            }
            out.push((path.to_string(), Zeroizing::new(super::raw(value))));
            return Ok(());
        };
        for (key, value) in map {
            if key.is_empty() || key.contains('/') {
                bail!("the key {key:?} can't be a part of a field's name");
            }
            let path = match path {
                "" => key.clone(),
                path => format!("{path}/{key}"),
            };
            walk(value, &path, out)?;
        }
        Ok(())
    }
    let mut out = Fields::new();
    let start = if value.is_object() { "" } else { SCALAR };
    walk(value, start, &mut out)?;
    if out.is_empty() {
        bail!("there is nothing in it");
    }
    Ok(out)
}

/// [`flatten`] back.
fn nested(fields: &[(String, Zeroizing<String>)]) -> Value {
    if let [(name, value)] = fields
        && name == SCALAR
    {
        return json!(value.as_str());
    }
    let mut all = json!({});
    for (path, value) in fields {
        let mut at = &mut all;
        for key in path.split('/') {
            if !at.is_object() {
                *at = json!({});
            }
            at = &mut at[key];
        }
        *at = json!(value.as_str());
    }
    all
}

/// The stores in `vault`, by collection.
fn stores(vault: &Vault) -> Result<Map<String, Value>> {
    let organization = vault.organization(ORGANIZATION)?;
    let mut all = Map::new();
    let collections = vault
        .collections
        .iter()
        .filter(|c| c.organization == organization.id);
    for collection in collections {
        let mut store = Map::new();
        for item in vault.items_in(collection) {
            let value = nested(&item.values);
            if store.insert(item.name.clone(), value).is_some() {
                bail!(
                    "{ORGANIZATION} has two items {}/{}",
                    collection.name,
                    item.name
                );
            }
        }
        all.insert(collection.name.clone(), Value::Object(store));
    }
    Ok(all)
}

fn cache() -> std::sync::MutexGuard<'static, Option<Map<String, Value>>> {
    READ.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the store `name` has in the vault, `None` when it isn't there (or
/// no vault has the stores).
pub fn get(name: &str) -> Result<Option<Value>> {
    let Some(context) = context() else {
        return Ok(None);
    };
    let mut read = cache();
    if read.is_none() {
        let all = wait(async {
            let session = vault_items::session(&context).await?;
            stores(&session.vault().await?)
        })
        .with_context(|| format!("the stores in {context}'s vault"))?;
        *read = Some(all);
    }
    Ok(read
        .as_ref()
        .and_then(|all| all.get(collection(name)))
        .cloned())
}

/// Puts `value` at the dotted `path` of the store `name` in the vault, with
/// `reason` as [`put`] takes it, and reads it back.
pub fn set(name: &str, path: &str, value: Value, reason: Option<&str>) -> Result<()> {
    let top = path.split('.').next().unwrap_or_default();
    let mut store = get(name)?.unwrap_or_else(|| json!({}));
    let mut at = &mut store;
    for key in path.split('.') {
        if !at.is_object() {
            *at = json!({});
        }
        at = &mut at[key];
    }
    *at = value;
    put(name, top, &store[top], reason)
}

/// Writes the key `top` of the store `name` as an item, `reason` in its
/// notes (what they say already without one), and reads it back.
pub fn put(name: &str, top: &str, value: &Value, reason: Option<&str>) -> Result<()> {
    let context = context().context("no vault has the stores (secrets_vault)")?;
    let fields = flatten(value).with_context(|| top.to_string())?;
    let collection = collection(name);
    let back = wait(async {
        let session = vault_items::session(&context).await?;
        write(&session, collection, top, &fields, reason).await?;
        stores(&session.vault().await?)
    })?;
    let there = back.get(collection).and_then(|s| s.get(top));
    let same = there.is_some_and(|v| flatten(v).is_ok_and(|f| sorted(f) == sorted(fields)));
    *cache() = Some(back);
    if !same {
        bail!("{collection}/{top} came back different from the vault");
    }
    Ok(())
}

fn sorted(mut fields: Fields) -> Fields {
    fields.sort_by(|a, b| a.0.cmp(&b.0));
    fields
}

async fn write(
    session: &Session,
    collection: &str,
    top: &str,
    fields: &Fields,
    reason: Option<&str>,
) -> Result<()> {
    let vault = session.vault().await?;
    let organization = vault.organization(ORGANIZATION)?;
    let place = match vault.collection(organization, collection) {
        Some(c) => c.clone(),
        None => {
            session
                .make_collection(organization, collection, &[])
                .await?
        }
    };
    let there = vault.items_in(&place).find(|i| i.name == top);
    let new = NewItem {
        name: top,
        notes: reason
            .or(there.map(|i| i.notes.as_str()))
            .unwrap_or_default(),
        values: fields,
    };
    match there {
        Some(item) if !item.note => {
            bail!("{collection}/{top} wasn't made by uz: change it in a Bitwarden app")
        }
        Some(item) => session.change_item(organization, &item.id, &new).await,
        None => session
            .make_item(organization, &place, &new)
            .await
            .map(|_| ()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_store_reads_the_same_from_the_vault() {
        for value in [
            json!("token"),
            json!({"clusterlean": "a", "idiomatic": "b"}),
            json!({"core": {"access_key": "a", "secret_key": "b"}}),
            // A file's name has a dot, and one is the start of another.
            json!({"bastion": {"ssh_host_rsa_key": "a\nb\n", "ssh_host_rsa_key.pub": "c"}}),
        ] {
            assert_eq!(nested(&flatten(&value).unwrap()), value);
        }
        let fields = flatten(&json!({"core": {"access_key": "a"}})).unwrap();
        assert_eq!(fields[0].0, "core/access_key");
    }

    #[test]
    fn what_an_item_cant_hold_is_refused() {
        for value in [json!({}), json!({"a": [1]}), json!({"a/b": "c"})] {
            assert!(flatten(&value).is_err(), "{value}");
        }
    }
}
