// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The Kubernetes API's allow-list in the user config (#60): the
//! `api_from` of the controllers' group (ADR-0002) in
//! `~/.config/uzcode/kube/<context>/groups.yaml`, which `uz kube group`
//! owns (`uz::kube::groups`). `uz kube lock` writes it there, and `lock`,
//! `enable` and `replace` deliver it from there, so a new controller of a
//! locked cluster comes up locked, and no host holds the only copy.
//!
//! The field holds who reaches the API besides the nodes and the bastions
//! that pass it on (those come from the inventory, so a new bastion is let
//! in without touching it): left out, nobody else; `[0.0.0.0/0, ::/0]`
//! ([`OPEN`], what `uz kube unlock` writes), anyone.

use std::fs;
use std::path::{Path, PathBuf};

use serde_yaml::{Mapping, Value};

use crate::error::{Context, Result};

/// What `api_from` says for an API open to anyone.
pub const OPEN: [&str; 2] = ["0.0.0.0/0", "::/0"];

/// The ConfigMap `uz kube group apply` delivers the groups to, and its
/// key (`uz::kube::groups::{NAMESPACE, CONFIG, CONFIG_KEY}`).
pub const NAMESPACE: &str = "uz-autoscaler";
pub const CONFIG: &str = "node-groups";
pub const CONFIG_KEY: &str = "groups.json";

const HEADER: &str = "# The node groups of this cluster (ADR-0002): `uz kube group save` writes\n\
                      # this file, `uz kube group apply` delivers it to the cluster.\n";

/// The groups' file of the kubeconfig context `context`.
pub fn groups_path(home: &Path, context: &str) -> PathBuf {
    home.join(".config/uzcode/kube")
        .join(context.replace('/', "_"))
        .join("groups.yaml")
}

/// Whether `from` is [`OPEN`]: anyone reaches the API.
pub fn is_open(from: &[String]) -> bool {
    OPEN.iter().all(|o| from.iter().any(|f| f == o))
}

/// What a controller's `api_from` (in /etc/uz/kube.toml) is, given the
/// group's field and the bastions that pass the API on: `None` (anyone)
/// for [`OPEN`], else the bastions and the field's sources.
pub fn deliverable(stored: Option<&[String]>, bastions: &[String]) -> Option<Vec<String>> {
    let stored = stored.unwrap_or_default();
    if is_open(stored) {
        return None;
    }
    let mut sources = bastions.to_vec();
    for source in stored {
        if !sources.contains(source) {
            sources.push(source.clone());
        }
    }
    Some(sources)
}

/// What the group's field is for a controller whose `api_from` is
/// `host`, the other way round: [`OPEN`] for anyone, else its sources but
/// the bastions, and left out when that leaves none.
pub fn storable(host: Option<&[String]>, bastions: &[String]) -> Option<Vec<String>> {
    let Some(host) = host else {
        return Some(OPEN.iter().map(|s| s.to_string()).collect());
    };
    let extra: Vec<String> = host
        .iter()
        .filter(|s| !bastions.contains(s))
        .cloned()
        .collect();
    (!extra.is_empty()).then_some(extra)
}

/// The controllers' group in a groups file, as read by [`read`].
#[derive(Debug, Clone, PartialEq)]
pub struct Controllers {
    /// The group's name.
    pub name: String,
    /// Its `api_from`.
    pub api_from: Option<Vec<String>>,
    /// The addresses of its `api` Floating IPs (#112): what kubeconfigs
    /// point at, in every controller's TLS names and allow-list.
    pub api_ips: Vec<String>,
}

impl Controllers {
    /// `others` (the bastions that pass the API on) and the API's own
    /// Floating IPs: the sources every controller lets in on top of the
    /// group's `api_from`. The one holding the IP reaches itself from it.
    pub fn with_api_ips(&self, others: &[String]) -> Vec<String> {
        let mut all = others.to_vec();
        for ip in &self.api_ips {
            if !all.contains(ip) {
                all.push(ip.clone());
            }
        }
        all
    }
}

/// The addresses of a group's Floating IPs for `purpose`.
fn ips_of(group: &Value, purpose: &str) -> Vec<String> {
    group
        .get("floating_ips")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter(|ip| ip.get("for").and_then(Value::as_str) == Some(purpose))
        .filter_map(|ip| ip.get("ip").and_then(Value::as_str))
        .filter(|ip| !ip.is_empty())
        .map(str::to_string)
        .collect()
}

/// [`all_api_ips`] of your user config (`$HOME`).
pub fn user_api_ips() -> Vec<String> {
    std::env::var_os("HOME")
        .map(|home| all_api_ips(Path::new(&home)))
        .unwrap_or_default()
}

/// The API's Floating IPs of every cluster with a groups file under
/// `home`'s user config: the addresses a bastion passing the API on to
/// `kube-controllers` passes it on to as well (#112).
pub fn all_api_ips(home: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(dirs) = fs::read_dir(home.join(".config/uzcode/kube")) else {
        return out;
    };
    let mut paths: Vec<PathBuf> = dirs
        .flatten()
        .map(|d| d.path().join("groups.yaml"))
        .filter(|p| p.is_file())
        .collect();
    paths.sort();
    for path in paths {
        if let Ok(Some(c)) = read(&path) {
            for ip in c.api_ips {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

/// [`all_edge_ips`] of your user config (`$HOME`).
pub fn user_edge_ips() -> Vec<String> {
    std::env::var_os("HOME")
        .map(|home| all_edge_ips(Path::new(&home)))
        .unwrap_or_default()
}

/// The ingress groups' Floating IPs of every cluster with a groups file
/// under `home`'s user config: where the edge answers for good, what a
/// bastion's `kube-edge` gateway passes on to (#185).
pub fn all_edge_ips(home: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(dirs) = fs::read_dir(home.join(".config/uzcode/kube")) else {
        return out;
    };
    let mut paths: Vec<PathBuf> = dirs
        .flatten()
        .map(|d| d.path().join("groups.yaml"))
        .filter(|p| p.is_file())
        .collect();
    paths.sort();
    for path in paths {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(doc) = serde_yaml::from_str::<Value>(&text) else {
            continue;
        };
        for (_, group) in groups_of(&doc).into_iter().flatten() {
            for ip in ips_of(group, "ingress") {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

/// The groups' mapping of a groups file's text.
fn groups_of(doc: &Value) -> Option<&Mapping> {
    doc.get("groups").and_then(Value::as_mapping)
}

/// The name of the group whose role is controller.
fn controllers_name(groups: &Mapping) -> Option<String> {
    groups
        .iter()
        .find(|(_, g)| g.get("role").and_then(Value::as_str) == Some("controller"))
        .and_then(|(n, _)| n.as_str().map(str::to_string))
}

fn api_from_of(group: &Value) -> Result<Option<Vec<String>>> {
    match group.get("api_from") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Sequence(items)) => items
            .iter()
            .map(|i| {
                i.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| err!("api_from holds addresses and CIDRs, not {i:?}"))
            })
            .collect::<Result<Vec<_>>>()
            .map(Some),
        Some(other) => bail!("api_from is a list of addresses and CIDRs, not {other:?}"),
    }
}

/// The controllers' group in the groups file's `text`, if it has one.
pub fn parse(text: &str) -> Result<Option<Controllers>> {
    let doc: Value = serde_yaml::from_str(text).ctx("parse the groups")?;
    let Some(groups) = groups_of(&doc) else {
        return Ok(None);
    };
    let Some(name) = controllers_name(groups) else {
        return Ok(None);
    };
    let group = &groups[name.as_str()];
    let api_from = api_from_of(group).with_ctx(|| format!("group {name}"))?;
    let api_ips = ips_of(group, "api");
    Ok(Some(Controllers {
        name,
        api_from,
        api_ips,
    }))
}

/// The controllers' group in the groups file at `path`; none when there is
/// no file or no such group.
pub fn read(path: &Path) -> Result<Option<Controllers>> {
    match fs::read_to_string(path) {
        Ok(text) => parse(&text).with_ctx(|| format!("in {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => bail!("read {}: {e}", path.display()),
    }
}

/// `text` with the controllers' `api_from` set to `from` (left out for
/// `None`), keeping the rest; none when it has no controllers' group.
pub fn with_api_from(text: &str, from: Option<&[String]>) -> Result<Option<String>> {
    let mut doc: Value = serde_yaml::from_str(text).ctx("parse the groups")?;
    let Some(name) = groups_of(&doc).and_then(controllers_name) else {
        return Ok(None);
    };
    let group = doc
        .get_mut("groups")
        .and_then(|g| g.get_mut(name.as_str()))
        .and_then(Value::as_mapping_mut)
        .ok_or_else(|| err!("group {name} is not a mapping"))?;
    match from {
        Some(from) => {
            let list = from.iter().map(|s| Value::from(s.as_str())).collect();
            group.insert("api_from".into(), Value::Sequence(list));
        }
        None => {
            group.remove("api_from");
        }
    }
    let body = serde_yaml::to_string(&doc).ctx("encode the groups")?;
    Ok(Some(format!("{HEADER}{body}")))
}

/// Set the controllers' `api_from` in the groups file at `path`. Whether
/// it changed; an error when there is no controllers' group to keep it.
pub fn write(path: &Path, from: Option<&[String]>) -> Result<bool> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("{} has no node groups", path.display())
        }
        Err(e) => bail!("read {}: {e}", path.display()),
    };
    if parse(&text)?.is_some_and(|c| c.api_from.as_deref() == from) {
        return Ok(false);
    }
    let Some(new) = with_api_from(&text, from)? else {
        bail!("{} has no controllers' group", path.display());
    };
    fs::write(path, new).with_ctx(|| format!("write {}", path.display()))?;
    Ok(true)
}

/// The groups in the ConfigMap's `groups.json` with the controllers'
/// `api_from` set to `from`; none when it has no controllers' group or
/// has that already.
pub fn config_with_api_from(json: &str, from: Option<&[String]>) -> Result<Option<String>> {
    let mut groups: serde_json::Value = serde_json::from_str(json).ctx("parse the groups")?;
    let Some(group) = groups.as_object_mut().and_then(|all| {
        all.values_mut()
            .find(|g| g["role"] == "controller")
            .and_then(serde_json::Value::as_object_mut)
    }) else {
        return Ok(None);
    };
    let want = from.map(|f| serde_json::json!(f));
    if group.get("api_from") == want.as_ref() {
        return Ok(None);
    }
    match want {
        Some(list) => group.insert("api_from".into(), list),
        None => group.remove("api_from"),
    };
    Ok(Some(
        serde_json::to_string_pretty(&groups).ctx("encode the groups")?,
    ))
}

/// Where `uz bastion apply` delivers each bastion group's keys and
/// settings (#111): a Secret beside the groups, `<group>.toml` the
/// group's bastion bundle ([`crate::bundle::Bundle::bastion`]). And the
/// ConfigMap a new bastion checks in to
/// ([`crate::daemon::checkin`]). `uz::kube::groups::{BASTION_KEYS,
/// BASTION_READY}`, the same.
pub const BASTION_KEYS: &str = "bastion-keys";
pub const BASTION_READY: &str = "bastion-ready";

/// The data key of `group`'s bundle in [`BASTION_KEYS`].
pub fn bastion_key(group: &str) -> String {
    format!("{group}.toml")
}

/// The names of the groups whose role is bastion, in the groups file's
/// `text`.
pub fn bastion_groups(text: &str) -> Result<Vec<String>> {
    let doc: Value = serde_yaml::from_str(text).ctx("parse the groups")?;
    Ok(groups_of(&doc)
        .into_iter()
        .flatten()
        .filter(|(_, g)| g.get("role").and_then(Value::as_str) == Some("bastion"))
        .filter_map(|(n, _)| n.as_str().map(str::to_string))
        .collect())
}

/// The mesh address of bastion group `name` in a groups file: where its
/// host is reached through the tunnel. None when `name` isn't a bastion
/// group or has no mesh address.
pub fn bastion_address(text: &str, name: &str) -> Result<Option<String>> {
    let doc: Value = serde_yaml::from_str(text).ctx("parse the groups")?;
    Ok(groups_of(&doc)
        .and_then(|groups| groups.get(name))
        .filter(|g| g.get("role").and_then(Value::as_str) == Some("bastion"))
        .and_then(|g| g.get("mesh")?.get("address")?.as_str())
        .map(str::to_string))
}

/// The mesh address of the first bastion group with one: the nodes of a
/// cluster that has a bastion are reached through it.
pub fn any_bastion_address(text: &str) -> Result<Option<String>> {
    let doc: Value = serde_yaml::from_str(text).ctx("parse the groups")?;
    Ok(groups_of(&doc).and_then(|groups| {
        groups
            .iter()
            .filter(|(_, g)| g.get("role").and_then(Value::as_str) == Some("bastion"))
            .find_map(|(_, g)| g.get("mesh")?.get("address")?.as_str())
            .map(str::to_string)
    }))
}

/// The address in an API URL like `https://[2001:db8::1]:6443`.
fn server_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let host = match rest.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => rest,
    };
    Some(host.trim_start_matches('[').trim_end_matches(']'))
}

/// The kubeconfig context of a cluster: the one whose server is at one of
/// `ids` (the controllers' addresses), else the one named like one of
/// them (`uz kube connect`'s default), the current one first.
pub fn context_for(kubeconfig: &Value, ids: &[String]) -> Option<String> {
    let has = |s: &str| ids.iter().any(|i| i == s);
    let server_of = |cluster: &str| {
        kubeconfig
            .get("clusters")?
            .as_sequence()?
            .iter()
            .find(|c| c.get("name").and_then(Value::as_str) == Some(cluster))?
            .get("cluster")?
            .get("server")?
            .as_str()
    };
    let current = kubeconfig.get("current-context").and_then(Value::as_str);
    let mut contexts: Vec<(&str, &str)> = kubeconfig
        .get("contexts")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let name = c.get("name")?.as_str()?;
            let cluster = c.get("context")?.get("cluster")?.as_str()?;
            Some((name, cluster))
        })
        .collect();
    contexts.sort_by_key(|(name, _)| Some(*name) != current);
    contexts
        .iter()
        .find(|(_, cluster)| server_of(cluster).and_then(server_host).is_some_and(has))
        .or_else(|| contexts.iter().find(|(name, _)| has(name)))
        .map(|(name, _)| name.to_string())
}

/// The kubeconfig kubectl here reads first: `$KUBECONFIG`'s first file,
/// else ~/.kube/config.
pub fn local_kubeconfig() -> Option<PathBuf> {
    if let Some(first) = std::env::var_os("KUBECONFIG")
        .as_ref()
        .and_then(|v| std::env::split_paths(v).find(|p| !p.as_os_str().is_empty()))
    {
        return Some(first);
    }
    Some(PathBuf::from(std::env::var_os("HOME")?).join(".kube/config"))
}

/// Where the cluster of the groups file at `path` (its directory is named
/// by the kubeconfig context) has its API, as a bastion of it reaches it,
/// and its CA (#140): the controllers' `api` Floating IP, else the
/// context's server, and the context's CA. What an admin shell's kubectl
/// on the bastion trusts.
pub fn cluster_api(path: &Path, kubeconfig: &Value) -> Result<crate::daemon::shell::Settings> {
    use base64::Engine as _;
    let dir = path
        .parent()
        .and_then(Path::file_name)
        .map(|d| d.to_string_lossy().into_owned())
        .ok_or_else(|| err!("{} isn't in a context's directory", path.display()))?;
    let named = |list: &str, name: &str| -> Option<Value> {
        kubeconfig
            .get(list)?
            .as_sequence()?
            .iter()
            .find(|c| c.get("name").and_then(Value::as_str) == Some(name))
            .cloned()
    };
    let context = kubeconfig
        .get("contexts")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .find(|c| {
            c.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.replace('/', "_") == dir)
        })
        .ok_or_else(|| err!("no kubeconfig context {dir}"))?;
    let cluster_name = context
        .get("context")
        .and_then(|c| c.get("cluster"))
        .and_then(Value::as_str)
        .ok_or_else(|| err!("context {dir} names no cluster"))?;
    let cluster = named("clusters", cluster_name)
        .and_then(|c| c.get("cluster").cloned())
        .ok_or_else(|| err!("no kubeconfig cluster {cluster_name}"))?;
    let ca = match (
        cluster
            .get("certificate-authority-data")
            .and_then(Value::as_str),
        cluster.get("certificate-authority").and_then(Value::as_str),
    ) {
        (Some(data), _) => {
            let pem = base64::engine::general_purpose::STANDARD
                .decode(data.trim())
                .map_err(|e| err!("cluster {cluster_name}'s CA: {e}"))?;
            String::from_utf8(pem).map_err(|_| err!("cluster {cluster_name}'s CA isn't PEM"))?
        }
        (None, Some(file)) => fs::read_to_string(file).with_ctx(|| format!("read {file}"))?,
        (None, None) => bail!("cluster {cluster_name} has no CA in the kubeconfig"),
    };
    let server = match read(path)?.and_then(|c| c.api_ips.first().cloned()) {
        Some(ip) => format!(
            "https://{}",
            crate::net::join_host_port(&ip, crate::kube::API_PORT)
        ),
        None => cluster
            .get("server")
            .and_then(Value::as_str)
            .ok_or_else(|| err!("cluster {cluster_name} has no server"))?
            .to_string(),
    };
    let settings = crate::daemon::shell::Settings { server, ca };
    settings.validate().ctx(cluster_name)?;
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    const GROUPS: &str = "# a comment\ngroups:\n  bastion:\n    role: bastion\n    size: 1\n  \
                          controllers:\n    role: controller\n    size: 3\n    max_age: 30d\n";

    #[test]
    fn a_bastions_shells_know_the_clusters_api_and_ca() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kube/core/groups.yaml");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        use base64::Engine as _;
        let kubeconfig: Value = serde_yaml::from_str(&format!(
            "clusters:\n- name: core\n  cluster:\n    server: https://10.0.0.1:6443\n    \
             certificate-authority-data: {}\ncontexts:\n- name: core\n  context:\n    \
             cluster: core\n    user: core\n",
            base64::engine::general_purpose::STANDARD.encode(ca)
        ))
        .unwrap();
        fs::write(&path, GROUPS).unwrap();
        let api = cluster_api(&path, &kubeconfig).unwrap();
        assert_eq!(api.server, "https://10.0.0.1:6443");
        assert_eq!(api.ca, ca);
        // The API's Floating IP, when the controllers have one.
        fs::write(
            &path,
            "groups:\n  controllers:\n    role: controller\n    floating_ips:\n    - ip: \
             167.233.177.58\n      for: api\n",
        )
        .unwrap();
        let api = cluster_api(&path, &kubeconfig).unwrap();
        assert_eq!(api.server, "https://167.233.177.58:6443");
        let other = dir.path().join("kube/edge/groups.yaml");
        assert!(cluster_api(&other, &kubeconfig).is_err());
    }

    #[test]
    fn the_bastion_groups_are_found_by_role() {
        assert_eq!(bastion_groups(GROUPS).unwrap(), ["bastion"]);
        assert!(bastion_groups("groups: {}\n").unwrap().is_empty());
        assert_eq!(bastion_key("bastion"), "bastion.toml");
    }

    #[test]
    fn a_bastion_is_reached_at_its_mesh_address() {
        let groups = "groups:\n  gate:\n    role: bastion\n    mesh:\n      address: 10.10.0.1\n";
        assert_eq!(
            bastion_address(groups, "gate").unwrap().as_deref(),
            Some("10.10.0.1")
        );
        assert_eq!(bastion_address(GROUPS, "bastion").unwrap(), None, "no mesh");
        assert_eq!(
            bastion_address(GROUPS, "controllers").unwrap(),
            None,
            "not a bastion"
        );
        assert_eq!(bastion_address(groups, "nope").unwrap(), None);
        assert_eq!(
            any_bastion_address(groups).unwrap().as_deref(),
            Some("10.10.0.1")
        );
        assert_eq!(any_bastion_address(GROUPS).unwrap(), None, "no mesh");
    }

    #[test]
    fn the_bastions_are_always_in_and_open_is_anyone() {
        let bastions = strings(&["81.27.109.188"]);
        assert_eq!(deliverable(None, &bastions), Some(bastions.clone()));
        assert_eq!(
            deliverable(
                Some(&strings(&["198.51.100.9", "81.27.109.188"])),
                &bastions
            ),
            Some(strings(&["81.27.109.188", "198.51.100.9"]))
        );
        assert_eq!(deliverable(Some(&strings(&OPEN)), &bastions), None);
        assert_eq!(deliverable(None, &[]), Some(Vec::new()));
    }

    #[test]
    fn what_a_host_has_is_stored_without_the_bastions() {
        let bastions = strings(&["81.27.109.188"]);
        assert_eq!(storable(Some(&bastions), &bastions), None);
        assert_eq!(
            storable(
                Some(&strings(&["81.27.109.188", "198.51.100.0/24"])),
                &bastions
            ),
            Some(strings(&["198.51.100.0/24"]))
        );
        assert_eq!(storable(None, &bastions), Some(strings(&OPEN)));
        // And back again.
        for host in [
            None,
            Some(strings(&["81.27.109.188"])),
            Some(strings(&["81.27.109.188", "2001:db8::/32"])),
        ] {
            let stored = storable(host.as_deref(), &bastions);
            assert_eq!(deliverable(stored.as_deref(), &bastions), host);
        }
    }

    #[test]
    fn the_apis_floating_ip_is_read_and_let_in() {
        let text = format!(
            "{GROUPS}    floating_ips:\n    - {{ip: 203.0.113.9, for: api}}\n    - {{for: api}}\n"
        );
        let c = parse(&text).unwrap().unwrap();
        assert_eq!(c.api_ips, ["203.0.113.9"]);
        let bastions = strings(&["81.27.109.188"]);
        let sources = c.with_api_ips(&bastions);
        assert_eq!(sources, ["81.27.109.188", "203.0.113.9"]);
        // Delivered with the rest, and never stored.
        assert_eq!(deliverable(None, &sources), Some(sources.clone()));
        assert_eq!(storable(Some(&sources), &sources), None);
        // Every cluster's, from the user config.
        let home = tempfile::tempdir().unwrap();
        let path = groups_path(home.path(), "prod");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &text).unwrap();
        assert_eq!(all_api_ips(home.path()), ["203.0.113.9"]);
    }

    #[test]
    fn the_controllers_group_keeps_the_list() {
        assert_eq!(
            parse(GROUPS).unwrap(),
            Some(Controllers {
                name: "controllers".into(),
                api_from: None,
                api_ips: Vec::new(),
            })
        );
        let from = strings(&["198.51.100.9"]);
        let text = with_api_from(GROUPS, Some(&from)).unwrap().unwrap();
        assert!(text.starts_with("# The node groups"));
        assert_eq!(parse(&text).unwrap().unwrap().api_from, Some(from));
        // The rest is kept.
        let doc: Value = serde_yaml::from_str(&text).unwrap();
        assert_eq!(doc["groups"]["controllers"]["max_age"], "30d");
        assert_eq!(doc["groups"]["bastion"]["role"], "bastion");
        assert!(doc["groups"]["bastion"].get("api_from").is_none());
        // Left out again.
        let text = with_api_from(&text, None).unwrap().unwrap();
        assert!(!text.contains("api_from"));
    }

    #[test]
    fn no_controllers_group_keeps_nothing() {
        let text = "groups:\n  workers:\n    role: worker\n";
        assert_eq!(parse(text).unwrap(), None);
        assert_eq!(with_api_from(text, Some(&strings(&OPEN))).unwrap(), None);
        assert!(parse("groups:\n  c:\n    role: controller\n    api_from: x\n").is_err());
    }

    #[test]
    fn writing_says_whether_it_changed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("groups.yaml");
        assert!(write(&path, None).is_err());
        fs::write(&path, GROUPS).unwrap();
        assert!(!write(&path, None).unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), GROUPS);
        let from = strings(&["198.51.100.9"]);
        assert!(write(&path, Some(&from)).unwrap());
        assert!(!write(&path, Some(&from)).unwrap());
        assert_eq!(read(&path).unwrap().unwrap().api_from, Some(from));
        assert_eq!(read(&dir.path().join("none.yaml")).unwrap(), None);
    }

    #[test]
    fn the_clusters_copy_follows() {
        let json = r#"{"controllers": {"role": "controller", "size": 3}, "w": {"role": "worker"}}"#;
        let from = strings(&["198.51.100.9"]);
        let new = config_with_api_from(json, Some(&from)).unwrap().unwrap();
        let groups: serde_json::Value = serde_json::from_str(&new).unwrap();
        assert_eq!(
            groups["controllers"]["api_from"],
            serde_json::json!(["198.51.100.9"])
        );
        assert!(groups["w"].get("api_from").is_none());
        assert_eq!(config_with_api_from(&new, Some(&from)).unwrap(), None);
        assert_eq!(config_with_api_from(json, None).unwrap(), None);
        let back = config_with_api_from(&new, None).unwrap().unwrap();
        assert!(!back.contains("api_from"));
    }

    #[test]
    fn the_context_is_the_one_at_a_controller() {
        let config: Value = serde_yaml::from_str(
            "current-context: work\n\
             clusters:\n- name: work\n  cluster: {server: https://192.0.2.1:6443}\n\
             - name: core\n  cluster: {server: https://2.31.0.145:6443}\n\
             - name: v6\n  cluster: {server: \"https://[2001:db8::1]:6443\"}\n\
             contexts:\n- name: work\n  context: {cluster: work, user: work}\n\
             - name: core\n  context: {cluster: core, user: core}\n\
             - name: edge\n  context: {cluster: v6, user: v6}\n",
        )
        .unwrap();
        let find = |ids: &[&str]| context_for(&config, &strings(ids));
        assert_eq!(find(&["10.0.0.2", "2.31.0.145"]).as_deref(), Some("core"));
        assert_eq!(find(&["2001:db8::1"]).as_deref(), Some("edge"));
        assert_eq!(find(&["cp-9", "core"]).as_deref(), Some("core"));
        assert_eq!(find(&["203.0.113.1"]), None);
    }

    #[test]
    fn groups_live_by_context() {
        assert_eq!(
            groups_path(Path::new("/home/u"), "a/b"),
            PathBuf::from("/home/u/.config/uzcode/kube/a_b/groups.yaml")
        );
    }
}
