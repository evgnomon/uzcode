// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What a round should do, from what's in the vault and in the cluster.

use std::collections::{BTreeMap, BTreeSet};
use uz::bitwarden::{Item, Vault};
use uz::kube::roles::vault_sync::{ORGANIZATION, key_problem, name_problem};
use zeroize::Zeroizing;

/// A Secret's data.
pub type Data = BTreeMap<String, Zeroizing<Vec<u8>>>;
/// A Secret's namespace and name.
pub type Place = (String, String);

/// A Secret that's there.
#[derive(Clone)]
pub struct Found {
    pub data: Data,
    /// vault-sync made it, or it was handed over.
    pub ours: bool,
    /// Its last change hasn't restarted what uses it yet.
    pub pending: bool,
}

/// What to do. The data is secret, so nothing here prints it.
#[derive(Default)]
pub struct Plan {
    pub create: Vec<(Place, Data)>,
    pub update: Vec<(Place, Data)>,
    /// Already written, but what uses it wasn't restarted.
    pub restart: Vec<Place>,
    /// How many Secrets are as the vault says.
    pub same: usize,
    /// What it won't do, and why: names only.
    pub problems: Vec<String>,
}

/// The Secret's data an item stands for.
pub fn data(item: &Item) -> Result<Data, String> {
    let mut out = Data::new();
    for (key, value) in &item.values {
        if let Some(why) = key_problem(key) {
            return Err(format!("the field {key:?} can't be a Secret's key: {why}"));
        }
        let value = Zeroizing::new(value.as_bytes().to_vec());
        if out.insert(key.clone(), value).is_some() {
            return Err(format!("the field {key} is there twice"));
        }
    }
    if out.is_empty() {
        return Err("it has no fields".into());
    }
    Ok(out)
}

/// The Secrets the vault asks for, and what's wrong with the others.
fn wanted(
    vault: &Vault,
    opted_in: &BTreeSet<String>,
    problems: &mut Vec<String>,
) -> BTreeMap<Place, Option<Data>> {
    let mut wanted: BTreeMap<Place, Option<Data>> = BTreeMap::new();
    let Ok(organization) = vault.organization(ORGANIZATION) else {
        problems.push(format!(
            "the account isn't in exactly one organization named {ORGANIZATION}"
        ));
        return wanted;
    };
    let mut seen = BTreeSet::new();
    let collections = vault
        .collections
        .iter()
        .filter(|c| c.organization == organization.id);
    for collection in collections {
        let namespace = &collection.name;
        let mut items = vault.items_in(collection).peekable();
        if items.peek().is_none() {
            continue;
        }
        if !opted_in.contains(namespace) {
            problems.push(format!(
                "{namespace}: no namespace of that name takes Secrets from the vault"
            ));
            continue;
        }
        if !seen.insert(namespace) {
            problems.push(format!("{namespace}: two collections have that name"));
        }
        for item in items {
            let place = (namespace.clone(), item.name.clone());
            let label = format!("{namespace}/{}", item.name);
            if let Some(why) = name_problem(&item.name) {
                problems.push(format!("{label}: not a Secret's name: {why}"));
                continue;
            }
            if let Some(before) = wanted.get_mut(&place) {
                // Which of the two is meant is anyone's guess.
                *before = None;
                problems.push(format!("{label}: two items have that name"));
                continue;
            }
            let data = data(item).map_err(|why| problems.push(format!("{label}: {why}")));
            wanted.insert(place, data.ok());
        }
    }
    wanted
}

/// What to do about `found`, every Secret in the namespaces of `opted_in`
/// that is ours or named by an item.
pub fn plan(vault: &Vault, opted_in: &BTreeSet<String>, found: &BTreeMap<Place, Found>) -> Plan {
    let mut plan = Plan::default();
    for what in &vault.unreadable {
        plan.problems.push(format!("not readable: {what}"));
    }
    let wanted = wanted(vault, opted_in, &mut plan.problems);
    for (place, data) in &wanted {
        // A problem already.
        let Some(data) = data else { continue };
        match found.get(place) {
            None => plan.create.push((place.clone(), data.clone())),
            Some(f) if !f.ours => plan.problems.push(format!(
                "{}/{}: a Secret of that name is there that vault-sync didn't make; \
                 `uz kube vault take` hands it over",
                place.0, place.1
            )),
            Some(f) if f.data != *data => plan.update.push((place.clone(), data.clone())),
            Some(f) if f.pending => plan.restart.push(place.clone()),
            Some(_) => plan.same += 1,
        }
    }
    for (place, _) in found
        .iter()
        .filter(|(p, f)| f.ours && !wanted.contains_key(p))
    {
        plan.problems.push(format!(
            "{}/{}: its item is gone from the vault; the Secret stays until someone deletes it",
            place.0, place.1
        ));
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use uz::bitwarden::Collection;

    fn item(id: &str, collection: &str, name: &str, values: &[(&str, &str)]) -> Item {
        Item {
            id: id.into(),
            organization: "o".into(),
            collections: vec![collection.into()],
            name: name.into(),
            notes: String::new(),
            values: values
                .iter()
                .map(|(k, v)| (k.to_string(), Zeroizing::new(v.to_string())))
                .collect(),
            trashed: false,
            note: true,
        }
    }

    fn vault(items: Vec<Item>) -> Vault {
        Vault {
            organizations: vec![uz::bitwarden::Organization::for_tests("o", ORGANIZATION)],
            collections: [("c", "app"), ("d", "closed")]
                .map(|(id, name)| Collection {
                    id: id.into(),
                    organization: "o".into(),
                    name: name.into(),
                })
                .to_vec(),
            items,
            unreadable: Vec::new(),
        }
    }

    fn secret(value: &str, ours: bool, pending: bool) -> Found {
        Found {
            data: Data::from([("KEY".to_string(), Zeroizing::new(value.as_bytes().to_vec()))]),
            ours,
            pending,
        }
    }

    fn run(items: Vec<Item>, found: &[(&str, Found)]) -> Plan {
        let found = found
            .iter()
            .map(|(n, f)| (("app".to_string(), n.to_string()), f.clone()))
            .collect();
        plan(&vault(items), &BTreeSet::from(["app".to_string()]), &found)
    }

    fn names(places: &[(Place, Data)]) -> Vec<&str> {
        places.iter().map(|((_, n), _)| n.as_str()).collect()
    }

    #[test]
    fn an_item_becomes_a_secret_and_a_change_reaches_it() {
        let p = run(
            vec![
                item("1", "c", "new", &[("KEY", "a")]),
                item("2", "c", "changed", &[("KEY", "b")]),
                item("3", "c", "same", &[("KEY", "a")]),
                item("4", "c", "half-done", &[("KEY", "a")]),
            ],
            &[
                ("changed", secret("a", true, false)),
                ("same", secret("a", true, false)),
                ("half-done", secret("a", true, true)),
            ],
        );
        assert_eq!(names(&p.create), ["new"]);
        assert_eq!(names(&p.update), ["changed"]);
        assert_eq!(p.restart, [("app".to_string(), "half-done".to_string())]);
        assert_eq!((p.same, p.problems.len()), (1, 0));
    }

    #[test]
    fn a_secret_it_didnt_make_is_left_alone() {
        let p = run(
            vec![item("1", "c", "theirs", &[("KEY", "b")])],
            &[("theirs", secret("a", false, false))],
        );
        assert!(p.create.is_empty() && p.update.is_empty());
        assert!(p.problems[0].contains("app/theirs"));
        // One with no item isn't even mentioned.
        let p = run(vec![], &[("theirs", secret("a", false, false))]);
        assert!(p.problems.is_empty());
    }

    #[test]
    fn a_deleted_item_leaves_its_secret_with_a_warning() {
        let mut gone = item("1", "c", "gone", &[("KEY", "a")]);
        gone.trashed = true;
        for items in [vec![], vec![gone]] {
            let p = run(items, &[("gone", secret("a", true, false))]);
            assert!(p.create.is_empty() && p.update.is_empty() && p.restart.is_empty());
            assert_eq!(p.problems.len(), 1);
            assert!(p.problems[0].contains("app/gone"));
        }
    }

    #[test]
    fn a_namespace_that_didnt_opt_in_gets_nothing() {
        let p = run(vec![item("1", "d", "x", &[("KEY", "a")])], &[]);
        assert!(p.create.is_empty());
        assert!(p.problems[0].starts_with("closed:"));
    }

    #[test]
    fn what_cant_be_a_secret_is_said_and_never_shown() {
        let p = run(
            vec![
                item("1", "c", "Not A Name", &[("KEY", "hush")]),
                item("2", "c", "twice", &[("KEY", "hush")]),
                item("3", "c", "twice", &[("KEY", "hush")]),
                item("4", "c", "bad-key", &[("a key", "hush")]),
                item("5", "c", "same-key", &[("K", "hush"), ("K", "hush")]),
                item("6", "c", "empty", &[]),
            ],
            &[("twice", secret("a", true, false))],
        );
        assert!(p.create.is_empty() && p.update.is_empty());
        assert_eq!(p.problems.len(), 5);
        assert!(p.problems.iter().all(|p| !p.contains("hush")));
    }

    #[test]
    fn without_its_organization_nothing_changes() {
        let mut v = vault(vec![item("1", "c", "x", &[("KEY", "a")])]);
        v.organizations.clear();
        let found = BTreeMap::from([(
            ("app".to_string(), "x".to_string()),
            secret("b", true, false),
        )]);
        let p = plan(&v, &BTreeSet::from(["app".to_string()]), &found);
        assert!(p.create.is_empty() && p.update.is_empty());
        assert_eq!(p.problems.len(), 2);
    }
}
