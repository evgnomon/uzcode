// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The secrets uz's commands need in a task, and whether they can be had
//! with nobody there: from the environment, or from a store that opens
//! without the GPG key (its vault password in the keyring). `uz secret
//! keyring check` lists them, `uz secret keyring sync` ends with it, and
//! `uz --drive` asks for the missing ones before it follows a milestone.
//!
//! Checking never prompts and never runs gpg: a store whose password only
//! gpg has counts as missing.

use super::{Store, field};
use serde_json::Value;
use std::collections::HashMap;

/// One secret a command needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Need {
    /// What it is, e.g. `mail clusterlean`, `hetzner`.
    pub name: String,
    /// The commands that read it.
    pub used_by: &'static str,
    /// Environment variables that stand for it, any one.
    pub env: Vec<String>,
    /// Where it is in the stores, the first found wins: (store, field).
    pub places: Vec<(String, String)>,
}

impl Need {
    fn new(name: &str, used_by: &'static str, env: &[&str], places: &[(&str, &str)]) -> Need {
        Need {
            name: name.to_string(),
            used_by,
            env: env.iter().map(|e| e.to_string()).collect(),
            places: places
                .iter()
                .map(|(s, f)| (s.to_string(), f.to_string()))
                .collect(),
        }
    }

    /// Where it is looked for, for messages: `HCLOUD_TOKEN or hetzner.prod
    /// in the default store`.
    pub fn wanted(&self) -> String {
        let mut ways = self.env.clone();
        ways.extend(
            self.places
                .iter()
                .map(|(store, f)| format!("{f} in {}", store_label(store))),
        );
        ways.join(" or ")
    }
}

fn store_label(name: &str) -> String {
    match name {
        "" => "the default store".to_string(),
        name => format!("store '{name}'"),
    }
}

/// The secrets uz's commands read: each mail account's password, the
/// Hetzner and UpCloud tokens, the Cloudflare token and the etcd snapshot
/// bucket's S3 keys.
pub fn needs() -> Vec<Need> {
    let repo = repofqn::fqn();
    let mut list = Vec::new();
    if let Ok(config) = crate::mail::inbox::Config::load() {
        for account in &config.accounts {
            let env = account.password_env();
            let mut need = Need::new(
                &format!("mail {}", account.name),
                "uz mail send, pull, configure",
                &[&env],
                &[],
            );
            if let Some(path) = &account.password_secret {
                need.places
                    .push((account.secret_store.clone(), path.clone()));
            }
            list.push(need);
        }
    }
    list.push(Need::new(
        "hetzner",
        "uz vm, uz kube group apply, uz mail configure",
        &["HCLOUD_TOKEN"],
        &[(&repo, "hetzner.prod"), ("", "hetzner.prod")],
    ));
    list.push(Need::new(
        "upcloud",
        "uz vm, uz kube group apply",
        &["UPCLOUD_TOKEN", "UPCLOUD_USERNAME"],
        &[(&repo, "upcloud.prod"), ("", "upcloud.prod")],
    ));
    list.push(Need::new(
        "cloudflare",
        "uz mail configure, uz kube (DNS)",
        &["CLOUDFLARE_API_TOKEN"],
        &[("", crate::kube::cloudflare::VAULT_FIELD)],
    ));
    list.push(Need::new(
        "s3 (etcd snapshots)",
        "uz kube snapshot",
        &[crate::kube::snapshot::ACCESS_KEY_ENV],
        &[("", crate::kube::snapshot::VAULT_KEY)],
    ));
    list
}

/// The stores the needs are looked for in, each once, in order: the ones
/// `uz secret keyring sync` copies by default.
pub fn stores(needs: &[Need]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for (store, _) in needs.iter().flat_map(|n| &n.places) {
        if !names.contains(store) {
            names.push(store.clone());
        }
    }
    names
}

/// Where a need was found, or why not.
pub type Found = Result<String, String>;

/// Looks each need up, without a prompt: the environment, then the stores
/// that open unattended. Each store is decrypted at most once.
pub fn check(needs: &[Need]) -> Vec<Found> {
    let mut stores: HashMap<String, Result<Value, String>> = HashMap::new();
    needs
        .iter()
        .map(|need| {
            if let Some(env) = need
                .env
                .iter()
                .find(|e| std::env::var(e).is_ok_and(|v| !v.trim().is_empty()))
            {
                return Ok(env.clone());
            }
            let mut why = Vec::new();
            for (store, path) in &need.places {
                let secrets = stores
                    .entry(store.clone())
                    .or_insert_with(|| unattended_secrets(store));
                match secrets {
                    Ok(all) => match field(all, path) {
                        Some(v) if !v.is_null() => {
                            return Ok(format!("{path} in {}", store_label(store)));
                        }
                        _ => why.push(format!("no {path} in {}", store_label(store))),
                    },
                    Err(err) => why.push(err.clone()),
                }
            }
            if need.places.is_empty() {
                why.push("no password_secret for it in the mail config".into());
            }
            why.dedup();
            Err(why.join("; "))
        })
        .collect()
}

/// The secrets of `name`, if it opens with nobody there.
fn unattended_secrets(name: &str) -> Result<Value, String> {
    let store = Store::open(name).map_err(|e| format!("{e:#}"))?;
    if !store.secret_file.is_file() {
        return Err(format!(
            "{} has no {}",
            store_label(name),
            store.secret_file.display()
        ));
    }
    match store.unattended() {
        Ok(true) => store.get().map_err(|e| format!("{e:#}")),
        Ok(false) => Err(format!(
            "the vault password of {} isn't in the keyring",
            store_label(name)
        )),
        Err(e) => Err(format!("{e:#}")),
    }
}

/// The report `uz secret keyring check` prints, a line per need, and how
/// many are missing.
pub fn report(needs: &[Need], found: &[Found]) -> (String, usize) {
    let mut text = String::new();
    let mut missing = 0;
    for (need, found) in needs.iter().zip(found) {
        match found {
            Ok(from) => text.push_str(&format!("ok       {}: {from}\n", need.name)),
            Err(why) => {
                missing += 1;
                text.push_str(&format!(
                    "missing  {} ({}), for {}: {why}\n",
                    need.name,
                    need.wanted(),
                    need.used_by
                ));
            }
        }
    }
    (text, missing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_environment_stands_for_a_secret() {
        let need = Need::new("x", "uz x", &["UZ_TEST_NEEDS_SET"], &[]);
        // SAFETY: only this test reads it.
        unsafe { std::env::set_var("UZ_TEST_NEEDS_SET", "v") };
        let found = check(std::slice::from_ref(&need));
        assert_eq!(found, vec![Ok("UZ_TEST_NEEDS_SET".to_string())]);
        let (text, missing) = report(&[need], &found);
        assert_eq!(missing, 0);
        assert!(text.starts_with("ok "), "{text}");
    }

    #[test]
    fn a_missing_secret_is_named() {
        let need = Need::new("mail a", "uz mail send", &["UZ_TEST_NEEDS_UNSET"], &[]);
        let found = check(std::slice::from_ref(&need));
        let (text, missing) = report(&[need], &found);
        assert_eq!(missing, 1);
        assert!(
            text.contains("missing  mail a (UZ_TEST_NEEDS_UNSET)"),
            "{text}"
        );
        assert!(text.contains("no password_secret"), "{text}");
        assert_eq!(
            Need::new(
                "h",
                "",
                &["HCLOUD_TOKEN"],
                &[("r", "hetzner.prod"), ("", "hetzner.prod")]
            )
            .wanted(),
            "HCLOUD_TOKEN or hetzner.prod in store 'r' or hetzner.prod in the default store"
        );
    }
}
