// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! A cluster whose controllers are all gone, back from the newest etcd
//! snapshot (ADR-0002, #126), behind `uz kube restore`.
//!
//! Lost quorum with one controller left recovers by itself (#104). With
//! none left nothing in the cluster can act, so this makes one controller
//! from outside: a server of the controllers' group, etcd reset from the
//! snapshot on it, and uzcoded running k3s on that data with what the
//! recovery kit keeps ([`super::kit`]: the server token, the API's
//! allow-list and names). The API's Floating IP goes to it, so kubeconfigs
//! stay as they are, and the autoscaler, which is in the snapshot, brings
//! the other controllers and groups back.
//!
//! What it restores is read from the snapshot itself ([`super::etcd`]),
//! before anything is made. Two clusters with one identity would fight
//! over the same Floating IPs, volumes and servers, so it refuses while
//! any controller of that cluster is still there ([`still_up`]). A
//! firewalled controller is silent on every port, so where the provider
//! can be asked, its word counts and not the network's.

use super::etcd::{Contents, Node};
use super::groups::{
    self, CONFIG, CONTROLLER_JOIN, GROUP_LABEL, Group, LEASE, NAMESPACE, PROVIDER_LABEL, Purpose,
    Role, SERVER_CLUSTER_LABEL, SERVER_GROUP_LABEL,
};
use super::join::{self, ControllerJoin, PUBLISHED, Release};
use super::kit::Part;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// The API's port, and etcd's peer port, which every controller has.
const API_PORT: u16 = 6443;
const PEER_PORT: u16 = 2380;
/// `uz_daemon::daemon::quorum::RESET_ANNOTATION`: this controller reset
/// etcd, so the ones made before are no members any more.
const RESET_ANNOTATION: &str = "uzcode.ai/etcd-reset";
/// The taint of a node that's gone, `decide::OUT_OF_SERVICE` of the
/// autoscaler: its pods and volumes move at once.
const OUT_OF_SERVICE: &str = "node.kubernetes.io/out-of-service=nodeshutdown:NoExecute";
/// The comment of the key this gets in with, taken off again after.
const KEY_COMMENT: &str = "uz-kube-restore";

/// The cluster a snapshot brings back.
#[derive(Debug, Clone)]
pub struct Target {
    pub cluster_id: String,
    /// The controllers' group.
    pub group_name: String,
    pub group: Group,
    pub controllers: Vec<Node>,
    /// The nodes that aren't controllers.
    pub others: Vec<Node>,
    /// The oldest k3s its controllers ran.
    pub version: String,
    /// The SSH key its servers take.
    pub ssh_key: Option<String>,
    /// The uzcoded build its new nodes install; none for a release.
    pub release: Option<Release>,
    pub join: ControllerJoin,
    pub namespaces: usize,
    pub secrets: usize,
}

impl Target {
    /// What `contents` brings back, with the recovery kit's `kit`.
    pub fn of(contents: &Contents, kit: &Part) -> Result<Target> {
        let config = |name: &str| {
            contents
                .configmaps
                .get(&format!("{NAMESPACE}/{name}"))
                .map(|data| json!({ "data": data }))
        };
        let settings = config(CONFIG).unwrap_or_default();
        let (group_name, group) = groups::groups_from_config(&settings)?
            .into_iter()
            .find(|(_, g)| g.role == Role::Controller)
            .with_context(|| {
                format!(
                    "the snapshot has no controllers' group ({NAMESPACE}/{CONFIG}), so nothing \
                     says what its controllers are, nor brings the others back"
                )
            })?;
        let (controllers, others): (Vec<Node>, Vec<Node>) =
            contents.nodes.iter().cloned().partition(|n| n.controller());
        let version = controllers
            .iter()
            .map(|n| n.version.clone())
            .filter(|v| !v.is_empty())
            .min_by_key(|v| join::version_key(v))
            .context("the snapshot has no controller that says which k3s it ran")?;
        // They go into a shell script.
        let odd = controllers
            .iter()
            .map(|n| &n.name)
            .chain([&version, &contents.cluster_id])
            .find(|t| {
                !t.chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".+-".contains(c))
            });
        if let Some(odd) = odd {
            bail!("the snapshot has {odd:?} for a node's name, a k3s release or its id");
        }
        let name = format!("{NAMESPACE}/{CONTROLLER_JOIN}");
        let entries: BTreeMap<String, ControllerJoin> = kit
            .values
            .get(&name)
            .with_context(|| format!("the recovery kit has no {name}, the cluster's server token"))?
            .iter()
            .filter_map(|(node, text)| Some((node.clone(), serde_json::from_str(text).ok()?)))
            .collect();
        // The snapshot's controllers first, then any the kit has.
        let from: Vec<&str> = controllers
            .iter()
            .map(|n| n.name.as_str())
            .filter(|n| entries.contains_key(*n))
            .chain(
                entries
                    .keys()
                    .map(String::as_str)
                    .filter(|e| !controllers.iter().any(|n| n.name == *e)),
            )
            .collect();
        let join = ControllerJoin::of(&group, &entries, &from)?;
        let release = match config(PUBLISHED) {
            Some(published) => Release::published(&published)?,
            None => None,
        };
        Ok(Target {
            cluster_id: contents.cluster_id.clone(),
            group_name,
            group,
            controllers,
            others,
            version,
            ssh_key: groups::ssh_key_from_config(&settings),
            release,
            join,
            namespaces: contents.namespaces.len(),
            secrets: contents.secrets.len(),
        })
    }

    /// The API's Floating IPs.
    pub fn api_ips(&self) -> Vec<String> {
        self.group
            .floating_ips
            .iter()
            .filter(|f| f.purpose == Purpose::Api && !f.ip.is_empty())
            .map(|f| f.ip.clone())
            .collect()
    }

    /// The providers its controllers may be at, each to be asked for its
    /// servers.
    pub fn providers(&self) -> BTreeSet<String> {
        let labelled = self
            .controllers
            .iter()
            .filter_map(|n| n.labels.get(PROVIDER_LABEL));
        self.group
            .providers
            .iter()
            .map(|o| &o.name)
            .chain(labelled)
            .filter(|p| cloud::Provider::parse(p).is_ok())
            .cloned()
            .collect()
    }

    /// Where its controller may go, the first first: `location` alone when
    /// given, else the group's places, the ones every Floating IP of the
    /// group reaches before the rest.
    pub fn places(&self, location: Option<&str>) -> Result<Vec<(String, String, String)>> {
        let mut places: Vec<(String, String, String)> = self
            .group
            .providers
            .iter()
            .flat_map(|o| {
                o.locations
                    .iter()
                    .map(|l| (o.name.clone(), l.clone(), o.server_type.clone()))
            })
            .filter(|(_, l, _)| location.is_none_or(|wanted| wanted == l))
            .collect();
        if places.is_empty() {
            bail!(
                "the group {} has no location {}",
                self.group_name,
                location.unwrap_or("at all")
            );
        }
        places.sort_by_key(|(p, l, _)| !self.group.ips_reach(p, l));
        Ok(places)
    }

    /// What it brings back, for the person who runs it.
    pub fn describe(&self, context: &str) -> String {
        let names = |nodes: &[Node]| {
            let names: Vec<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
            if names.is_empty() {
                "none".to_string()
            } else {
                names.join(", ")
            }
        };
        let api = self.api_ips();
        let from = match &self.join.api_from {
            None => "open to anyone, as it was".to_string(),
            Some(from) => format!("from the nodes and {} only, as it was", from.join(", ")),
        };
        format!(
            "cluster      {context}, {}\n\
             controllers  {}: one new one is made, the autoscaler makes the rest\n\
             other nodes  {}\n\
             holds        {} namespaces, {} Secrets\n\
             k3s          {}\n\
             API          {}, {from}",
            self.cluster_id,
            names(&self.controllers),
            names(&self.others),
            self.namespaces,
            self.secrets,
            self.version,
            if api.is_empty() {
                "on the new controller's own address (the group has no Floating IP for it)".into()
            } else {
                format!("on {}", api.join(", "))
            },
        )
    }
}

/// The controllers of `target` that are still there, each with how that
/// shows. Empty: they're all gone, and it may be restored.
///
/// `servers` is what each provider has now, by provider: a server there
/// that isn't off is a controller that's up, whatever the network says, as
/// its firewall drops what it doesn't know. One made since the snapshot
/// carries the cluster's labels. A controller elsewhere is asked for on the
/// network, with `answers`, and so are the `api` addresses kubectl uses.
pub fn still_up(
    target: &Target,
    servers: &BTreeMap<String, Vec<cloud::Server>>,
    api: &[(String, u16)],
    answers: impl Fn(&str, u16) -> bool,
) -> Vec<String> {
    let mut up = Vec::new();
    for (provider, list) in servers {
        for s in list {
            let labelled = s.labels.get(SERVER_CLUSTER_LABEL) == Some(&target.cluster_id)
                && s.labels.get(SERVER_GROUP_LABEL) == Some(&target.group_name);
            // Made by hand, it has no labels: its name or its address.
            let known = target.controllers.iter().any(|n| {
                n.labels.get(PROVIDER_LABEL).is_none_or(|p| p == provider)
                    && (n.name == s.name
                        || s.public_ip4
                            .as_ref()
                            .is_some_and(|ip| n.addresses.contains(ip)))
            });
            if (labelled || known) && !matches!(s.status.as_str(), "off" | "stopped") {
                up.push(format!(
                    "{} is {} at {provider} {} ({})",
                    s.name,
                    s.status,
                    s.location,
                    s.public_ip4.as_deref().unwrap_or("no address")
                ));
            }
        }
    }
    for n in &target.controllers {
        // Its provider was asked: gone there is gone, and its address may
        // be someone else's by now.
        if n.labels
            .get(PROVIDER_LABEL)
            .is_some_and(|p| servers.contains_key(p))
        {
            continue;
        }
        if let Some((ip, port)) = n
            .addresses
            .iter()
            .flat_map(|ip| [(ip, API_PORT), (ip, PEER_PORT)])
            .find(|(ip, port)| answers(ip, *port))
        {
            up.push(format!("{} answers on {ip} port {port}", n.name));
        }
    }
    for (host, port) in api {
        if answers(host, *port) {
            up.push(format!("the API answers on {host} port {port}"));
        }
    }
    up
}

/// Whether a host answers on `host:port`: it took the connection or
/// refused it.
pub fn answers(host: &str, port: u16) -> bool {
    use std::net::{TcpStream, ToSocketAddrs};
    let Ok(addresses) = (host, port).to_socket_addrs() else {
        return false;
    };
    addresses.into_iter().any(|a| {
        match TcpStream::connect_timeout(&a, std::time::Duration::from_secs(4)) {
            Ok(_) => true,
            Err(e) => e.kind() == std::io::ErrorKind::ConnectionRefused,
        }
    })
}

/// The host and port of an API's URL, `https://192.0.2.1:6443`.
pub fn api_address(url: &str) -> Option<(String, u16)> {
    let url = reqwest::Url::parse(url).ok()?;
    let host = url.host_str()?.trim_matches(['[', ']']).to_string();
    Some((host, url.port_or_known_default()?))
}

/// A key pair as `ssh-keygen` writes it.
pub struct KeyPair {
    pub private: String,
    pub public: String,
}

impl KeyPair {
    /// A new one, in `dir` as `name`.
    pub fn make(dir: &std::path::Path, name: &str) -> Result<KeyPair> {
        let path = dir.join(name);
        let out = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", KEY_COMMENT, "-f"])
            .arg(&path)
            .output()
            .context("running ssh-keygen; is OpenSSH installed?")?;
        if !out.status.success() {
            bail!(
                "ssh-keygen: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(KeyPair {
            private: std::fs::read_to_string(&path)?,
            public: std::fs::read_to_string(path.with_extension("pub"))?
                .trim()
                .to_string(),
        })
    }
}

/// The user-data the new controller boots with: the SSH host key it shows
/// (`host`), so the token only goes to the server that was made, and the
/// key this gets in with (`login`). Both are for the restore alone:
/// [`tidy`] replaces them.
pub fn user_data(host: &KeyPair, login: &KeyPair) -> String {
    let private: String = host.private.lines().map(|l| format!("    {l}\n")).collect();
    format!(
        "#cloud-config\n\
         # The first controller of a cluster `uz kube restore` brings back.\n\
         ssh_deletekeys: true\n\
         ssh_keys:\n  ed25519_private: |\n{private}  ed25519_public: {}\n\
         ssh_authorized_keys:\n- {}\n",
        host.public, login.public
    )
}

/// Where the snapshot goes on the new controller. k3s unzips one that's
/// named so.
pub fn snapshot_path(name: &str) -> &'static str {
    if name.ends_with(".zip") {
        "/root/uz-restore-snapshot.zip"
    } else {
        "/root/uz-restore-snapshot"
    }
}

/// k3s's kubectl as the admin of the restored cluster.
pub const KUBECTL: &str =
    "k3s kubectl --kubeconfig /etc/rancher/k3s/k3s.yaml --request-timeout=15s";

/// What the new controller `node` runs as root to become the cluster,
/// with the snapshot at `snapshot`. It holds the token, so it goes over
/// ssh's stdin (`sh -s`), never a command line. It ends with the API up.
///
/// etcd is reset first, by k3s alone; uzcoded then finds its data and runs
/// k3s on it with the settings a controller of the cluster has, so nothing
/// ever runs on the snapshot with other ones.
///
/// The controllers the snapshot knows are gone, but Kubernetes would only
/// see that in minutes, and give what ran there minutes more: CoreDNS among
/// it, without which the autoscaler finds no provider. So they're fenced as
/// the autoscaler fences a dead node (tainted out-of-service, their pods
/// deleted), and its Lease goes, so it starts here now.
pub fn script(
    target: &Target,
    node: &join::Node,
    release: &Release,
    snapshot: &str,
) -> Result<String> {
    let bundle = join::founding_bundle(node, &target.version, &target.join)?;
    let gone: Vec<&str> = target.controllers.iter().map(|n| n.name.as_str()).collect();
    let config = serde_yaml::to_string(&json!({
        "token": target.join.token,
        "node-name": node.name,
        "secrets-encryption": target.join.hardened,
    }))?;
    Ok(format!(
        r#"restore() {{
set -eu
umask 077
command -v curl >/dev/null || {{ apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq curl; }} >/dev/null
curl -sfL --retry 5 -o /root/uz-restore-k3s.sh https://get.k3s.io
INSTALL_K3S_EXEC=server INSTALL_K3S_SKIP_START=true INSTALL_K3S_SKIP_ENABLE=true INSTALL_K3S_VERSION='{version}' sh /root/uz-restore-k3s.sh >/dev/null
mkdir -p /etc/rancher/k3s
cat > /etc/rancher/k3s/config.yaml <<'UZ_CONFIG'
{config}UZ_CONFIG
log=/root/uz-restore.log
k3s server --cluster-reset --cluster-reset-restore-path={snapshot} >$log 2>&1 || grep -q 'has been reset' $log || {{ echo "etcd isn't reset from the snapshot:"; tail -n 8 $log; exit 1; }}
rm -f {snapshot}
cat > /root/uz-restore-join.sh <<'UZ_JOIN'
{join}UZ_JOIN
sh /root/uz-restore-join.sh >$log 2>&1 || {{ echo "uzcoded didn't start:"; tail -n 8 $log; exit 1; }}
k() {{ {KUBECTL} "$@"; }}
up() {{ [ "$(k get --raw /readyz 2>/dev/null)" = ok ] && k get node '{name}' >/dev/null 2>&1; }}
tries=0
until up; do
  tries=$((tries + 1))
  [ $tries -lt 300 ] || {{ echo "the API isn't up:"; journalctl -u k3s -n 15 --no-pager -o cat; exit 1; }}
  sleep 2
done
id=$(k get namespace kube-system -o 'jsonpath={{.metadata.uid}}')
[ "$id" = '{id}' ] || {{ echo "this is cluster $id, not {id}"; exit 1; }}
k annotate --overwrite node '{name}' {RESET_ANNOTATION}=$(date +%s) >/dev/null
for gone in {gone}; do
  k taint --overwrite node "$gone" {OUT_OF_SERVICE} >/dev/null
  k delete pod -A --field-selector "spec.nodeName=$gone" --force --grace-period=0 --wait=false >/dev/null
done
k -n {NAMESPACE} delete lease {LEASE} --ignore-not-found >/dev/null
}}
restore </dev/null
"#,
        version = target.version,
        join = join::user_data(&bundle, release),
        name = node.name,
        id = target.cluster_id,
        gone = gone.join(" "),
    ))
}

/// Takes what was only for the restore off the new controller: the key
/// that got in, the host key its user-data has, and the files with the
/// token.
pub fn tidy() -> String {
    format!(
        "set -eu\nrm -f /root/uz-restore*\n\
         sed -i '/ {KEY_COMMENT}$/d' /root/.ssh/authorized_keys\n\
         rm -f /etc/ssh/ssh_host_*\nssh-keygen -A >/dev/null\nsystemctl restart ssh\n"
    )
}

/// The nodes of `kubectl get nodes -o json` the autoscaler has to be told
/// to replace: in a group, no controllers, and not Ready. They joined
/// through the controllers that are gone and know no other, so they can't
/// come back; and as they may be most of the cluster, the autoscaler takes
/// them for a network that's down and leaves them be, unless their Node is
/// deleted.
pub fn cut_off(nodes: &Value) -> Vec<String> {
    nodes["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|n| {
            let labels = &n["metadata"]["labels"];
            labels[GROUP_LABEL].is_string() && labels[groups::CONTROL_PLANE_LABEL] != "true"
        })
        .filter(|n| !n["metadata"]["deletionTimestamp"].is_string() && !ready(n))
        .filter_map(|n| n["metadata"]["name"].as_str())
        .map(str::to_string)
        .collect()
}

pub fn ready(node: &Value) -> bool {
    node["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["type"] == "Ready" && c["status"] == "True")
}

/// How many Ready nodes each group has, of how many it wants, for the
/// groups whose nodes join the cluster; and whether all have theirs, with
/// no node left over that isn't Ready.
pub fn progress(groups: &groups::Groups, nodes: &Value) -> (String, bool) {
    let items = nodes["items"].as_array().cloned().unwrap_or_default();
    let mut all = items.iter().all(ready);
    let text: Vec<String> = groups
        .iter()
        .filter(|(_, g)| g.role != Role::Bastion)
        .map(|(name, g)| {
            let have = items
                .iter()
                .filter(|n| n["metadata"]["labels"][GROUP_LABEL] == name.as_str() && ready(n))
                .count();
            all &= have >= g.floor() as usize;
            format!("{name} {have}/{}", g.floor())
        })
        .collect();
    (text.join(", "), all)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a_node(name: &str, controller: bool, provider: Option<&str>, ip: &str) -> Node {
        let mut labels = BTreeMap::new();
        if controller {
            labels.insert(groups::CONTROL_PLANE_LABEL.to_string(), "true".to_string());
        }
        if let Some(p) = provider {
            labels.insert(PROVIDER_LABEL.to_string(), p.to_string());
        }
        Node {
            name: name.into(),
            labels,
            addresses: vec![ip.into()],
            version: "v1.36.5+k3s1".into(),
        }
    }

    fn contents() -> Contents {
        let groups = json!({
            "controllers": {
                "role": "controller",
                "providers": [{"name": "hetzner", "server_type": "cx23", "locations": ["fsn1", "nbg1", "hel1"]}],
                "size": 3,
                "floating_ips": [{"ip": "203.0.113.9", "for": "api", "provider": "hetzner", "location": "fsn1"}],
            },
            "workers": {
                "role": "worker",
                "zone": "worker",
                "providers": [{"name": "hetzner", "server_type": "cx23", "locations": ["fsn1"]}],
                "size": 1,
            },
        });
        let mut old = a_node("cp-2", true, Some("hetzner"), "192.0.2.2");
        old.version = "v1.36.10+k3s1".into();
        Contents {
            cluster_id: "uid-1".into(),
            namespaces: vec!["kube-system".into(), "uz-autoscaler".into()],
            nodes: vec![
                a_node("cp-1", true, Some("hetzner"), "192.0.2.1"),
                old,
                a_node("w-1", false, Some("hetzner"), "192.0.2.4"),
            ],
            configmaps: [(
                "uz-autoscaler/node-groups".to_string(),
                BTreeMap::from([
                    ("groups.json".to_string(), groups.to_string()),
                    (
                        "ssh_public_key".to_string(),
                        "ssh-ed25519 AAAA me".to_string(),
                    ),
                ]),
            )]
            .into(),
            secrets: ["a/b".to_string()].into(),
        }
    }

    fn kit() -> Part {
        let join = json!({
            "token": "K10ca::server:secret",
            "api_from": ["81.27.109.188"],
            "tls_san": ["api.example.com"],
            "hardened": true,
        });
        Part {
            context: "core".into(),
            made: 1,
            values: [(
                "uz-autoscaler/controller-join".to_string(),
                BTreeMap::from([("cp-1".to_string(), join.to_string())]),
            )]
            .into(),
        }
    }

    fn target() -> Target {
        Target::of(&contents(), &kit()).unwrap()
    }

    fn server(name: &str, status: &str, ip: &str, labels: &[(&str, &str)]) -> cloud::Server {
        cloud::Server {
            provider: "hetzner".into(),
            id: name.into(),
            name: name.into(),
            status: status.into(),
            location: "fsn1".into(),
            public_ip4: Some(ip.into()),
            labels: labels
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..cloud::Server::default()
        }
    }

    fn at_hetzner(list: Vec<cloud::Server>) -> BTreeMap<String, Vec<cloud::Server>> {
        [("hetzner".to_string(), list)].into()
    }

    const SILENT: fn(&str, u16) -> bool = |_, _| false;

    #[test]
    fn the_snapshot_and_the_kit_say_what_comes_back() {
        let t = target();
        assert_eq!(t.group_name, "controllers");
        assert_eq!((t.controllers.len(), t.others.len()), (2, 1));
        // The oldest a controller ran.
        assert_eq!(t.version, "v1.36.5+k3s1");
        // The allow-list and the names as they were, the API's IP in both.
        assert_eq!(
            t.join.api_from,
            Some(vec!["81.27.109.188".to_string(), "203.0.113.9".to_string()])
        );
        assert_eq!(t.join.tls_san, ["api.example.com", "203.0.113.9"]);
        let says = t.describe("core");
        for part in [
            "core, uid-1",
            "cp-1, cp-2",
            "w-1",
            "2 namespaces, 1 Secrets",
            "203.0.113.9",
        ] {
            assert!(says.contains(part), "{part} in {says}");
        }
        assert_eq!(t.places(Some("nbg1")).unwrap().len(), 1);
        assert_eq!(t.places(None).unwrap()[0].1, "fsn1");
        assert!(t.places(Some("ash")).is_err());
    }

    #[test]
    fn without_the_token_or_the_groups_nothing_is_restored() {
        let e = Target::of(&contents(), &Part::default()).unwrap_err();
        assert!(e.to_string().contains("server token"), "{e}");
        let mut bare = contents();
        bare.configmaps.clear();
        let e = Target::of(&bare, &kit()).unwrap_err();
        assert!(e.to_string().contains("controllers' group"), "{e}");
        let mut odd = contents();
        odd.nodes
            .iter_mut()
            .for_each(|n| n.version = "v1'; reboot".into());
        assert!(Target::of(&odd, &kit()).is_err());
    }

    #[test]
    fn it_restores_only_once_every_controller_is_gone() {
        let t = target();
        assert!(still_up(&t, &at_hetzner(vec![]), &[], SILENT).is_empty());
        // Another cluster's servers, and this one's worker, are no
        // controllers of it.
        let others = vec![
            server(
                "cp-9",
                "running",
                "192.0.2.9",
                &[("uzcode-cluster", "uid-2"), ("uzcode-group", "controllers")],
            ),
            server(
                "w-1",
                "running",
                "192.0.2.4",
                &[("uzcode-cluster", "uid-1"), ("uzcode-group", "workers")],
            ),
        ];
        assert!(still_up(&t, &at_hetzner(others), &[], SILENT).is_empty());
        // One left, silent behind its firewall, is one too many.
        let one = at_hetzner(vec![server("cp-2", "running", "192.0.2.2", &[])]);
        let up = still_up(&t, &one, &[], SILENT);
        assert_eq!(up.len(), 1);
        assert!(up[0].contains("cp-2 is running at hetzner fsn1"), "{up:?}");
        // Booting counts; off doesn't.
        let booting = at_hetzner(vec![server("cp-2", "starting", "192.0.2.2", &[])]);
        assert_eq!(still_up(&t, &booting, &[], SILENT).len(), 1);
        let off = at_hetzner(vec![server("cp-2", "off", "192.0.2.2", &[])]);
        assert!(still_up(&t, &off, &[], SILENT).is_empty());
    }

    #[test]
    fn a_controller_the_snapshot_doesnt_know_counts_too() {
        let t = target();
        // Made after the snapshot: the cluster's labels say so.
        let new = server(
            "controllers-x1",
            "running",
            "192.0.2.7",
            &[("uzcode-cluster", "uid-1"), ("uzcode-group", "controllers")],
        );
        assert_eq!(still_up(&t, &at_hetzner(vec![new]), &[], SILENT).len(), 1);
        // Renamed at its provider, on the same address.
        let renamed = server("old-cp", "running", "192.0.2.1", &[]);
        assert_eq!(
            still_up(&t, &at_hetzner(vec![renamed]), &[], SILENT).len(),
            1
        );
    }

    #[test]
    fn a_controller_no_provider_knows_is_asked_for_on_the_network() {
        let mut t = target();
        // Its provider says it's gone: whoever has its address now isn't it.
        let theirs = |ip: &str, _: u16| ip == "192.0.2.1";
        assert!(still_up(&t, &at_hetzner(vec![]), &[], theirs).is_empty());
        // A hand-made one at no provider we can ask.
        t.controllers[0].labels.remove(PROVIDER_LABEL);
        let up = still_up(&t, &at_hetzner(vec![]), &[], theirs);
        assert!(up[0].contains("cp-1 answers on 192.0.2.1"), "{up:?}");
        let etcd_only = |ip: &str, port: u16| ip == "192.0.2.1" && port == 2380;
        assert_eq!(still_up(&t, &at_hetzner(vec![]), &[], etcd_only).len(), 1);
    }

    #[test]
    fn an_api_that_answers_stops_it() {
        let api = [("203.0.113.9".to_string(), 6443)];
        let on = |ip: &str, port: u16| ip == "203.0.113.9" && port == 6443;
        let up = still_up(&target(), &at_hetzner(vec![]), &api, on);
        assert_eq!(up, ["the API answers on 203.0.113.9 port 6443"]);
        assert_eq!(
            api_address("https://203.0.113.9:6443"),
            Some(("203.0.113.9".into(), 6443))
        );
        assert_eq!(
            api_address("https://[2001:db8::1]:6443").unwrap().0,
            "2001:db8::1"
        );
        assert_eq!(api_address("nonsense"), None);
    }

    #[test]
    fn the_script_resets_etcd_before_uzcoded_starts_k3s() {
        let t = target();
        let node = join::Node {
            name: "controllers-n1".into(),
            group_name: &t.group_name,
            group: &t.group,
            provider: "hetzner",
            location: "fsn1",
        };
        let release = Release::parse("v1", "https://example.com/v1", "ab  uzcoded-x86_64").unwrap();
        let s = script(&t, &node, &release, snapshot_path("a.zip")).unwrap();
        let at = |text: &str| s.find(text).unwrap_or_else(|| panic!("no {text} in {s}"));
        assert!(
            at("--cluster-reset-restore-path=/root/uz-restore-snapshot.zip")
                < at("cluster_init = true")
        );
        assert!(at("sh /root/uz-restore-join.sh") < at("uzcode.ai/etcd-reset="));
        assert!(at("secrets-encryption: true") < at("k3s server --cluster-reset"));
        assert!(s.contains("[ \"$id\" = 'uid-1' ]"));
        // The lost controllers are fenced, and only they.
        assert!(s.contains("for gone in cp-1 cp-2; do"), "{s}");
        // The bucket isn't in it: nothing there is written or read.
        assert!(!s.contains("etcd-s3"));
        assert_eq!(
            snapshot_path("etcd-snapshot-cp-1-5"),
            "/root/uz-restore-snapshot"
        );
    }

    #[test]
    fn the_new_server_shows_the_host_key_it_was_given() {
        let pair = |private: &str, public: &str| KeyPair {
            private: private.into(),
            public: public.into(),
        };
        let text = user_data(
            &pair("-----BEGIN\nabc\n", "ssh-ed25519 H c"),
            &pair("no", "ssh-ed25519 L uz-kube-restore"),
        );
        assert!(text.starts_with("#cloud-config\n"));
        let v: Value = serde_yaml::from_str(&text).unwrap();
        assert_eq!(v["ssh_keys"]["ed25519_private"], "-----BEGIN\nabc\n");
        assert_eq!(v["ssh_authorized_keys"][0], "ssh-ed25519 L uz-kube-restore");
        // The key that gets in stays here.
        assert!(!text.contains("no\n"));
        assert!(tidy().contains("/ uz-kube-restore$/d"));
    }

    #[test]
    fn nodes_that_cant_come_back_are_handed_to_the_autoscaler() {
        let node = |name: &str, labels: Value, status: &str| {
            json!({
                "metadata": {"name": name, "labels": labels},
                "status": {"conditions": [{"type": "Ready", "status": status}]},
            })
        };
        let mut going = node("w-3", json!({"uzcode.ai/group": "workers"}), "Unknown");
        going["metadata"]["deletionTimestamp"] = json!("2026-12-31T00:00:00Z");
        let nodes = json!({"items": [
            node("cp-1", json!({"uzcode.ai/group": "controllers", "node-role.kubernetes.io/control-plane": "true"}), "Unknown"),
            node("w-1", json!({"uzcode.ai/group": "workers"}), "Unknown"),
            node("w-2", json!({"uzcode.ai/group": "workers"}), "True"),
            going,
            node("mine", json!({}), "Unknown"),
        ]});
        assert_eq!(cut_off(&nodes), ["w-1"]);
        let groups = groups::groups_from_config(&json!({
            "data": contents().configmaps["uz-autoscaler/node-groups"]
        }))
        .unwrap();
        let (text, done) = progress(&groups, &nodes);
        assert_eq!(text, "controllers 0/3, workers 1/1");
        assert!(!done);
    }
}
