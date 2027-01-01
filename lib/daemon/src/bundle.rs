// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What the control node delivers to a host that the host can't work
//! out itself, one optional section per daemon module. `uzcoded join`
//! hands each section to its module ([`crate::setup::join`]), and the
//! daemon takes it from there.
//!
//! The mesh has one: a member's keypair and its config.toml, which is
//! derived from the whole topology, so it is rendered on the control
//! node, which has the inventory and the vault. `uz net mesh apply`
//! builds and delivers it.
//!
//! The firewall has one too: the host's [`crate::firewall::Settings`],
//! edited with `uz net firewall` and delivered so the daemon on the host
//! picks the policy up.
//!
//! And Kubernetes: the host's [`crate::kube::Settings`], written by
//! `uz kube` so the daemon there runs it as a k3s controller.
//!
//! And calling home: the [`crate::callhome::Settings`] `uz daemon register`
//! hands a host, a one-time token to register with uzcode.ai.
//!
//! And the host's own addresses: the [`crate::address::Settings`] with the
//! Floating IPs of its group, which the join bundle of a group's node
//! carries (`uz kube group add`, #91) along with its Kubernetes settings.
//!
//! And a group's bastion (ADR-0002, #111): its SSH host keys
//! ([`crate::daemon::ssh::HostKeys`]) from the vault, beside its mesh
//! delivery and firewall ([`Bundle::bastion`], which `uz bastion apply`
//! delivers to the cluster for the autoscaler), and where it checks in
//! once it's up ([`crate::daemon::checkin::Settings`]). And the cluster
//! it passes the API on to, which kubectl in its admin shells uses
//! ([`crate::daemon::shell::Settings`], #140).
//!
//! The file can hold a private key: it only ever sits in 0700
//! directories, and is removed again once join has run.

use std::collections::BTreeMap;
use std::fs;

use serde::{Deserialize, Serialize};

use crate::callhome;
use crate::daemon::mesh;
use crate::error::{Context, Result};
use crate::firewall::Settings;
use crate::inventory::{GROUP, Inventory};
use crate::kube;
use crate::remote::Target;
use crate::setup::BINARY_PATH;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Bundle {
    /// The host's inventory name, for messages.
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<mesh::Delivery>,
    /// The host's firewall settings, when `uz net firewall` delivered a
    /// new policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall: Option<Settings>,
    /// The host's Kubernetes settings, when `uz kube` delivered them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kube: Option<kube::Settings>,
    /// Where to call home and the token to register with, when
    /// `uz daemon register` delivered them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callhome: Option<callhome::Settings>,
    /// The Floating IPs of the host's group, which it answers on, when its
    /// join bundle gave them (`uz kube group add`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<crate::address::Settings>,
    /// The host's SSH host keys: a bastion's, from the vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<crate::daemon::ssh::HostKeys>,
    /// Where a new bastion checks in once it's up (the autoscaler's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkin: Option<crate::daemon::checkin::Settings>,
    /// A bastion's cluster, for kubectl in its admin shells (#140): the
    /// API it passes on and the CA (public).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<crate::daemon::shell::Settings>,
}

impl Bundle {
    /// The mesh delivery for member `name`. `private_keys` is the
    /// vault's content.
    pub fn mesh_for_host(
        inv: &Inventory,
        private_keys: &BTreeMap<String, String>,
        name: &str,
    ) -> Result<Bundle> {
        let host = inv
            .host(name)
            .ok_or_else(|| err!("{name} is not in the inventory"))?;
        if !host.mesh_enabled {
            bail!("{name} is not in the mesh; `uz net mesh add {name}` puts it there");
        }

        let private_key = private_keys.get(name).cloned().unwrap_or_default();
        if private_key.is_empty() {
            bail!(
                "no private key for {name} in group_vars/{GROUP}/secrets.yml. It is written \
                 there by `uz net mesh add`; if the host predates that, re-add it or insert \
                 the key with `ansible-vault edit`."
            );
        }

        let cfg = inv.config_for(name)?;
        let body = toml::to_string(&cfg).with_ctx(|| format!("encode config for {name}"))?;
        Ok(Bundle {
            host: name.to_string(),
            mesh: Some(mesh::Delivery {
                private_key,
                public_key: host.public_key.clone(),
                config: format!("{}{body}", config_header(name)),
            }),
            shell: cluster_api(host),
            ..Bundle::default()
        })
    }

    /// What a group's bastion `name` comes up with (#111): its mesh
    /// delivery (its key and config, the gateways expanded as `uz net
    /// mesh apply` has them), its firewall as the inventory keeps it, and
    /// its SSH host keys from the vault (`host_keys`). The autoscaler adds
    /// its Floating IP and where it checks in.
    pub fn bastion(
        inv: &Inventory,
        private_keys: &BTreeMap<String, String>,
        host_keys: &crate::inventory::vault::HostKeys,
        name: &str,
    ) -> Result<Bundle> {
        let host = inv
            .host(name)
            .ok_or_else(|| err!("{name} is not in the inventory"))?;
        if host.gateway.is_empty() {
            bail!("{name} passes nothing on (no uzcode_gateway): it isn't a bastion");
        }
        let mut bundle = Bundle::mesh_for_host(inv, private_keys, name)?;
        if host_keys.is_empty() {
            bail!(
                "no SSH host keys for {name} in group_vars/{GROUP}/secrets.yml; `uz bastion save \
                 --from-host` takes them from it"
            );
        }
        let ssh = crate::daemon::ssh::HostKeys {
            host_keys: host_keys.clone(),
        };
        ssh.validate().ctx(name)?;
        bundle.firewall = host.firewall.clone().map(|mut f| {
            // Who SSH comes through is the host's own to know.
            f.ssh_via.clear();
            f
        });
        bundle.ssh = Some(ssh);
        Ok(bundle)
    }

    pub fn encode(&self) -> Result<String> {
        toml::to_string(self).ctx("encode bundle")
    }

    pub fn load(path: &str) -> Result<Bundle> {
        let body = fs::read_to_string(path).with_ctx(|| format!("read {path}"))?;
        toml::from_str(&body).with_ctx(|| format!("parse {path}"))
    }

    /// Hand the bundle to `uzcoded join` on `target`. It may hold a
    /// secret, so it only ever sits in 0700 directories, here and there,
    /// and both go away afterwards.
    pub fn deliver(&self, target: &Target) -> Result<()> {
        let local = tempfile::Builder::new()
            .prefix("uz-bundle-")
            .tempdir()
            .ctx("create a staging directory")?;
        let path = local.path().join("bundle.toml");
        fs::write(&path, self.encode()?).ctx("write the bundle")?;

        let dir = target.stage(&[("bundle.toml", path.as_path())])?;
        let result = target
            .run_as_root(&[
                BINARY_PATH.to_string(),
                "join".to_string(),
                format!("{dir}/bundle.toml"),
            ])
            .with_ctx(|| {
                format!(
                    "join (if the daemon is missing or older than this, `uz daemon install {}` \
                     first)",
                    self.host
                )
            });
        target.remove_all(&dir);
        result
    }
}

fn config_header(name: &str) -> String {
    format!(
        "{delivered}{name}.\n\
         #\n\
         # Derived from the mesh topology in the inventory, not written by hand:\n\
         # the address below was allocated by `uz net mesh add`, and every [[peer]]\n\
         # is another member of the {GROUP} group. There is no private_key here by\n\
         # design - it lives root-only in {dir}/private.key.\n\n",
        dir = crate::keys::DIR,
        delivered = crate::forget::DELIVERED,
    )
}

/// The cluster a group's bastion passes the Kubernetes API on to, for
/// kubectl in its admin shells (#140): from its groups file and the
/// kubeconfig here. None for any other host, or with a note when it
/// can't be told; the bastion's shells then go without kubectl.
fn cluster_api(host: &crate::inventory::Host) -> Option<crate::daemon::shell::Settings> {
    let path = host.group_file.as_ref()?;
    let passes_api = host
        .gateway
        .iter()
        .any(|g| g.split(':').nth(1) == Some(&kube::API_PORT.to_string()));
    if !passes_api {
        return None;
    }
    let found = (|| -> Result<crate::daemon::shell::Settings> {
        let kubeconfig = crate::kube_groups::local_kubeconfig()
            .ok_or_else(|| err!("no kubeconfig (HOME isn't set)"))?;
        let text = fs::read_to_string(&kubeconfig)
            .with_ctx(|| format!("read {}", kubeconfig.display()))?;
        let doc: serde_yaml::Value =
            serde_yaml::from_str(&text).with_ctx(|| format!("parse {}", kubeconfig.display()))?;
        crate::kube_groups::cluster_api(path, &doc)
    })();
    match found {
        Ok(settings) => Some(settings),
        Err(e) => {
            eprintln!(
                "note: {}: kubectl in its admin shells won't know the cluster: {e}",
                host.name
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `uz kube group add` puts in a new server's user-data
    /// (`uz::kube::join::bundle`, whose test checks the same shape).
    #[test]
    fn a_groups_join_bundle_decodes() {
        let text = r#"host = "ci-3f9a1c"

[kube]
enabled = true
agent = true
server = "https://2.31.7.49:6443"
token = "K10abc::abcdef.0123456789abcdef"
version = "v1.36.5+k3s1"
peers = ["2.31.0.145", "2.31.7.49"]
controllers = ["2.31.0.145", "2.31.7.49"]
hardened = true
zone = "ci"
node_name = "ci-3f9a1c"
labels = ["uzcode.ai/group=ci", "uzcode.ai/template=0a1b2c3d4e", "uzcode.ai/provider=hetzner", "topology.kubernetes.io/region=fsn1", "topology.kubernetes.io/zone=fsn1"]

[address]
floating_ips = ["203.0.113.7"]
"#;
        let bundle: Bundle = toml::from_str(text).unwrap();
        let kube = bundle.kube.unwrap();
        kube.validate().unwrap();
        assert!(kube.agent && kube.hardened);
        assert_eq!(kube.node_name, "ci-3f9a1c");
        assert_eq!(kube.labels.len(), 5);
        assert_eq!(kube.controllers.unwrap().len(), 2);
        assert_eq!(bundle.address.unwrap().floating_ips, ["203.0.113.7"]);
    }

    /// What the autoscaler puts in a new controller's user-data
    /// (`uz::kube::join::controller_bundle`, whose test checks the same
    /// shape): a k3s server joining etcd with the server token.
    #[test]
    fn a_controllers_join_bundle_decodes() {
        let text = r#"host = "controllers-x1y2z3"

[kube]
enabled = true
agent = false
server = "https://2.31.7.49:6443"
token = "K10ca::server:secret"
tls_san = ["api.example.com", "203.0.113.9"]
version = "v1.36.5+k3s1"
peers = ["2.31.0.145", "2.31.7.49"]
controllers = ["2.31.0.145", "2.31.7.49"]
api_from = ["81.27.109.188"]
no_traefik = true
node_name = "controllers-x1y2z3"
labels = ["uzcode.ai/group=controllers", "uzcode.ai/provider=hetzner", "topology.kubernetes.io/region=fsn1"]

[address]
floating_ips = ["203.0.113.9"]
"#;
        let bundle: Bundle = toml::from_str(text).unwrap();
        let kube = bundle.kube.unwrap();
        kube.validate().unwrap();
        assert!(!kube.agent && kube.no_traefik && !kube.cluster_init);
        assert_eq!(kube.tls_san.len(), 2);
        assert_eq!(kube.api_from, Some(vec!["81.27.109.188".to_string()]));
        assert!(kube.zone.is_empty());
    }

    /// The bundle of a restored cluster's first controller (`uz kube
    /// restore`, `uz::kube::join::founding_bundle`): it joins none, and runs
    /// etcd on the data it finds.
    #[test]
    fn a_founding_controllers_bundle_decodes() {
        let text = r#"
host = "controllers-x1y2z3"

[kube]
enabled = true
agent = false
cluster_init = true
token = "K10ca::server:secret"
tls_san = ["203.0.113.9"]
version = "v1.36.5+k3s1"
peers = []
controllers = []
api_from = ["81.27.109.188"]
hardened = true
node_name = "controllers-x1y2z3"
labels = ["uzcode.ai/group=controllers"]
"#;
        let bundle: Bundle = toml::from_str(text).unwrap();
        let kube = bundle.kube.unwrap();
        kube.validate().unwrap();
        assert!(kube.runs_etcd() && kube.server.is_empty());
        let config = crate::kube::k3s_config(&kube, &crate::config::Config::default()).unwrap();
        assert!(config.contains("cluster-init: true"), "{config}");
        assert!(!config.contains("\nserver:"), "{config}");
    }

    /// A group's bastion (#111): its mesh delivery, firewall and SSH host
    /// keys, which `uz bastion apply` delivers; the autoscaler appends its
    /// Floating IP and where it checks in (`uz::kube::join::
    /// bastion_bundle`, whose test checks the same shape).
    #[test]
    fn a_bastions_bundle_carries_its_keys_and_the_autoscaler_adds_the_rest() {
        let settings = "uzcode_network: 10.10.0.0/24\nuzcode_interface: wg-uzcode\n";
        let member = |address: &str, extra: &str| {
            format!(
                "uzcode_mesh_enabled: true\nuzcode_address: {address}\nuzcode_public_key: \
                 key-{address}\n{extra}"
            )
        };
        let vars = BTreeMap::from([
            (
                "bastion",
                member(
                    "10.10.0.1",
                    "uzcode_endpoint: 198.51.100.7:51820\nuzcode_gateway:\n  - \
                     tcp:6443:203.0.113.5\nuzcode_firewall:\n  enabled: true\n  wg_from:\n  - \
                     home.example.net\n  keep_on_stop: true\n",
                ),
            ),
            ("laptop", member("10.10.0.2", "")),
        ]);
        let (_tmp, inv) = crate::inventory::tests::new_inventory(settings, &vars);
        let private = BTreeMap::from([("bastion".to_string(), "priv".to_string())]);
        let keys = BTreeMap::from([
            ("ssh_host_ed25519_key".to_string(), "PRIVATE\n".to_string()),
            (
                "ssh_host_ed25519_key.pub".to_string(),
                "ssh-ed25519 AAAA root@bastion\n".to_string(),
            ),
        ]);

        let err = Bundle::bastion(&inv, &private, &BTreeMap::new(), "bastion")
            .unwrap_err()
            .to_string();
        assert!(err.contains("uz bastion save --from-host"), "{err}");
        let err = Bundle::bastion(&inv, &private, &keys, "laptop")
            .unwrap_err()
            .to_string();
        assert!(err.contains("isn't a bastion"), "{err}");

        let bundle = Bundle::bastion(&inv, &private, &keys, "bastion").unwrap();
        let mesh = bundle.mesh.as_ref().unwrap();
        assert_eq!(mesh.private_key, "priv");
        let cfg = mesh.parsed_config().unwrap();
        assert_eq!(cfg.gateway_source, "198.51.100.7");
        assert!(bundle.firewall.as_ref().unwrap().keep_on_stop);
        assert!(bundle.kube.is_none());

        // The autoscaler appends tables to what's stored.
        let text = format!(
            "{}\n[address]\nfloating_ips = [\"198.51.100.7\"]\n\n[checkin]\nserver = \
             \"https://2.31.7.49:6443\"\ntoken = \"abcdef.0123456789abcdef\"\nca = \"PEM\"\nname \
             = \"bastion-x1y2z3\"\nnamespace = \"uz-autoscaler\"\nconfigmap = \
             \"bastion-ready\"\nexpires = 1700000000\n",
            bundle.encode().unwrap()
        );
        let back: Bundle = toml::from_str(&text).unwrap();
        assert_eq!(back.ssh.unwrap().public(), ["ssh-ed25519 AAAA"]);
        assert_eq!(back.address.unwrap().floating_ips, ["198.51.100.7"]);
        let checkin = back.checkin.unwrap();
        checkin.validate().unwrap();
        assert_eq!(checkin.name, "bastion-x1y2z3");
        assert!(back.mesh.is_some() && back.firewall.is_some());
    }

    #[test]
    fn a_mesh_bundle_without_a_firewall_section_still_decodes() {
        let text = "host = \"edge\"\n\
                    [mesh]\n\
                    private_key = \"k\"\n\
                    public_key = \"p\"\n\
                    config = \"\"\n";
        let bundle: Bundle = toml::from_str(text).unwrap();
        assert!(bundle.firewall.is_none());
        assert!(bundle.kube.is_none());
        assert!(bundle.mesh.is_some());
    }

    #[test]
    fn a_firewall_section_round_trips() {
        let bundle = Bundle {
            host: "edge".into(),
            mesh: None,
            firewall: Some(Settings {
                ssh_port: Some(2657),
                allow: vec!["tcp:443".into()],
                ..Settings::default()
            }),
            ..Bundle::default()
        };

        let back: Bundle = toml::from_str(&bundle.encode().unwrap()).unwrap();
        let settings = back.firewall.expect("firewall section");
        assert_eq!(settings.ssh_port, Some(2657));
        assert_eq!(settings.allow, vec!["tcp:443".to_string()]);
        assert!(settings.enabled);
    }

    #[test]
    fn a_kube_section_round_trips() {
        let bundle = Bundle {
            host: "edge".into(),
            kube: Some(kube::Settings {
                enabled: true,
                token: "t".into(),
                ..kube::Settings::default()
            }),
            ..Bundle::default()
        };
        let back: Bundle = toml::from_str(&bundle.encode().unwrap()).unwrap();
        assert_eq!(back.kube, bundle.kube);
    }

    #[test]
    fn a_callhome_section_round_trips() {
        let bundle = Bundle {
            host: "edge".into(),
            callhome: Some(callhome::Settings {
                endpoint: "https://api.uzcode.ai".into(),
                token: "1a2b.t".into(),
                name: "edge".into(),
            }),
            ..Bundle::default()
        };
        let back: Bundle = toml::from_str(&bundle.encode().unwrap()).unwrap();
        assert_eq!(back.callhome, bundle.callhome);
        assert!(back.mesh.is_none());
    }
}
