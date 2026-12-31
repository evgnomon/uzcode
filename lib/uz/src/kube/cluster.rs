// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What `uz kube sync` knows about the cluster before any task runs,
//! read with kubectl from the context it targets: the counterpart of the
//! machine [`Facts`](crate::configure::facts::Facts).

use crate::kube::roles::static_site;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::process::{Command, Stdio};

/// The label control-plane nodes carry.
pub const CONTROL_PLANE: &str = "node-role.kubernetes.io/control-plane";

/// The annotation that makes a storage class the default.
pub const DEFAULT_CLASS: &str = "storageclass.kubernetes.io/is-default-class";

/// The node label saying which zone a node is in (ADR-0001), set by
/// `uz kube enable --zone` as the admin: a kubelet can't set a
/// `node-restriction.kubernetes.io/` label on its own node.
pub const ZONE_LABEL: &str = "node-restriction.kubernetes.io/zone";

/// The zone the edge proxies run in, and nothing else.
pub const ZONE_INGRESS: &str = "ingress";

/// The zone the workspaces run in, and nothing else (ADR-0001, Amendments
/// 2 and 6).
pub const ZONE_WORKSPACE: &str = "workspace";

/// The taint key of a zone's nodes, and the namespace label that lets a
/// namespace's pods tolerate it.
pub const ZONE_TAINT_KEY: &str = "uzcode.ai/zone";

/// The IngressClass k3s's own Traefik serves.
pub const TRAEFIK_CLASS: &str = "traefik";

/// The annotation a controller's uzcode daemon puts on its node: `open`
/// while its API (6443) takes the internet, `locked` while it takes the
/// nodes and the bastion only (`uz kube lock`).
pub const API_FROM_ANNOTATION: &str = "uzcode.ai/api-from";
pub const API_LOCKED: &str = "locked";

/// The annotation every node's uzcode daemon puts on its node: `open`
/// while its SSH takes the internet, `locked` while it takes the bastion
/// or the sources of `uz net firewall ssh-from` only. Locked is
/// [`API_LOCKED`].
pub const SSH_FROM_ANNOTATION: &str = "uzcode.ai/ssh-from";

/// The annotation an edge node's uzcode daemon puts on its node: `locked`
/// while its firewall keeps the staff port (8443) to the bastions and the
/// cluster, `open` while it doesn't (#187). Locked is [`API_LOCKED`].
pub const STAFF_FROM_ANNOTATION: &str = "uzcode.ai/staff-from";

#[derive(Debug, Clone, Default)]
pub struct Cluster {
    /// The kubeconfig context every kubectl and helm call is pinned to, so
    /// switching contexts during a run cannot redirect it.
    pub context: String,
    /// The API server of that context.
    pub server: String,
    pub nodes: Vec<Node>,
    pub storage_classes: Vec<StorageClass>,
    pub claims: Vec<Claim>,
    /// The IngressClasses there are, `traefik` while k3s's Traefik runs.
    pub ingress_classes: Vec<String>,
    /// The sites that are only pages, and their settings.
    pub static_sites: Vec<static_site::Found>,
}

#[derive(Debug, Clone, Default)]
pub struct Node {
    pub name: String,
    pub control_plane: bool,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    pub taints: Vec<Taint>,
    /// Its internal and external IPs, as the kubelet reports them.
    pub addresses: Vec<String>,
    /// The addresses its pods get (`spec.podCIDRs`).
    pub pod_cidrs: Vec<String>,
}

impl Node {
    pub fn label(&self, key: &str) -> Option<&str> {
        self.labels.get(key).map(String::as_str)
    }

    /// Whether the node is in the ingress zone.
    pub fn ingress(&self) -> bool {
        self.label(ZONE_LABEL) == Some(ZONE_INGRESS)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(default)]
pub struct Taint {
    pub key: String,
    pub value: Option<String>,
    pub effect: String,
}

#[derive(Debug, Clone, Default)]
pub struct StorageClass {
    pub name: String,
    pub provisioner: String,
    pub default: bool,
}

/// A PersistentVolumeClaim, for the report.
#[derive(Debug, Clone, Default)]
pub struct Claim {
    pub namespace: String,
    pub name: String,
    pub class: String,
    pub phase: String,
}

impl Cluster {
    /// Reads the cluster behind `context`, or kubectl's current context.
    pub fn load(context: Option<&str>) -> Result<Cluster> {
        let context = match context {
            Some(c) => c.to_string(),
            None => current_context()?,
        };
        let server = kubectl(&[
            "config",
            "view",
            "--minify",
            "--context",
            &context,
            "-o",
            "jsonpath={.clusters[0].cluster.server}",
        ])?
        .trim()
        .to_string();
        let get = |kind: &str, all: bool| -> Result<String> {
            let mut args = vec!["--context", &context, "get", kind, "-o", "json"];
            if all {
                args.push("-A");
            }
            kubectl(&args).with_context(|| format!("reading the {kind} of context {context}"))
        };
        let namespaces = serde_json::from_str(&get("namespaces", false)?)?;
        let configmaps = [
            &["--context", &context, "get"],
            &static_site::CONFIGMAPS[..],
            &["-o", "json"],
        ]
        .concat();
        let configmaps = kubectl(&configmaps)
            .with_context(|| format!("reading the static sites of context {context}"))?;
        Ok(Cluster {
            static_sites: static_site::found(&namespaces, &serde_json::from_str(&configmaps)?),
            nodes: parse_nodes(&get("nodes", false)?)?,
            storage_classes: parse_storage_classes(&get("storageclasses", false)?)?,
            claims: parse_claims(&get("persistentvolumeclaims", true)?)?,
            ingress_classes: parse_names(&get("ingressclasses", false)?)?,
            context,
            server,
        })
    }
}

impl Cluster {
    /// Whether k3s's Traefik still runs, so it holds ports 80 and 443 and
    /// the roles keep their Ingresses for it.
    pub fn traefik(&self) -> bool {
        self.ingress_classes.iter().any(|c| c == TRAEFIK_CLASS)
    }

    /// The nodes of the ingress zone, none when the cluster has no zones.
    pub fn ingress_nodes(&self) -> Vec<&Node> {
        self.nodes.iter().filter(|n| n.ingress()).collect()
    }

    /// The addresses the workspace zone's pods get: its nodes' pod ranges,
    /// as CIDRs. None when the cluster has no such zone.
    pub fn workspace_pod_cidrs(&self) -> Vec<String> {
        self.nodes
            .iter()
            .filter(|n| n.label(ZONE_LABEL) == Some(ZONE_WORKSPACE))
            .flat_map(|n| n.pod_cidrs.iter().cloned())
            .collect()
    }
}

/// The nodes the edge publishes its ports on: the ingress zone when there
/// is one, else the workers, as `envoy_gateway` places the Envoys: not on
/// a controller or a zone's tainted nodes.
pub fn edge_nodes(nodes: &[Node]) -> Vec<&Node> {
    let ingress: Vec<&Node> = nodes.iter().filter(|n| n.ingress()).collect();
    if !ingress.is_empty() {
        return ingress;
    }
    nodes
        .iter()
        .filter(|n| !n.control_plane && n.taints.iter().all(|t| t.key != ZONE_TAINT_KEY))
        .collect()
}

/// The context kubectl points at.
pub fn current_context() -> Result<String> {
    Ok(kubectl(&["config", "current-context"])
        .context("kubectl has no current context; pass --context or `uz kube connect HOST`")?
        .trim()
        .to_string())
}

/// Runs kubectl and returns its stdout, failing with its stderr.
pub fn kubectl(args: &[&str]) -> Result<String> {
    let out = Command::new("kubectl")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .context("running kubectl; is it installed?")?;
    if !out.status.success() {
        bail!(
            "`kubectl {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[derive(Deserialize)]
struct List<T> {
    items: Vec<T>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Meta {
    name: String,
    namespace: String,
    labels: BTreeMap<String, String>,
    annotations: BTreeMap<String, String>,
}

fn items<T: DeserializeOwned>(json: &str) -> Result<Vec<T>> {
    Ok(serde_json::from_str::<List<T>>(json)?.items)
}

pub fn parse_nodes(json: &str) -> Result<Vec<Node>> {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    #[serde(rename_all = "camelCase")]
    struct Spec {
        taints: Vec<Taint>,
        #[serde(rename = "podCIDRs")]
        pod_cidrs: Vec<String>,
    }
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Address {
        address: String,
    }
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Status {
        addresses: Vec<Address>,
    }
    #[derive(Deserialize)]
    struct Raw {
        metadata: Meta,
        #[serde(default)]
        spec: Spec,
        #[serde(default)]
        status: Status,
    }
    let mut nodes: Vec<Node> = items::<Raw>(json)?
        .into_iter()
        .map(|n| Node {
            control_plane: n.metadata.labels.contains_key(CONTROL_PLANE),
            name: n.metadata.name,
            labels: n.metadata.labels,
            annotations: n.metadata.annotations,
            taints: n.spec.taints,
            pod_cidrs: n.spec.pod_cidrs,
            addresses: n.status.addresses.into_iter().map(|a| a.address).collect(),
        })
        .collect();
    nodes.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(nodes)
}

fn parse_names(json: &str) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct Raw {
        metadata: Meta,
    }
    Ok(items::<Raw>(json)?
        .into_iter()
        .map(|r| r.metadata.name)
        .collect())
}

fn parse_storage_classes(json: &str) -> Result<Vec<StorageClass>> {
    #[derive(Deserialize)]
    struct Raw {
        metadata: Meta,
        #[serde(default)]
        provisioner: String,
    }
    Ok(items::<Raw>(json)?
        .into_iter()
        .map(|s| StorageClass {
            default: s
                .metadata
                .annotations
                .get(DEFAULT_CLASS)
                .map(String::as_str)
                == Some("true"),
            name: s.metadata.name,
            provisioner: s.provisioner,
        })
        .collect())
}

fn parse_claims(json: &str) -> Result<Vec<Claim>> {
    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    struct Spec {
        storage_class_name: String,
    }
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Status {
        phase: String,
    }
    #[derive(Deserialize)]
    struct Raw {
        metadata: Meta,
        #[serde(default)]
        spec: Spec,
        #[serde(default)]
        status: Status,
    }
    Ok(items::<Raw>(json)?
        .into_iter()
        .map(|c| Claim {
            namespace: c.metadata.namespace,
            name: c.metadata.name,
            class: c.spec.storage_class_name,
            phase: c.status.phase,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_nodes_with_roles_and_taints() {
        let json = r#"{"items":[
          {"metadata":{"name":"w","labels":{"provider":"hetzner"}},"spec":{}},
          {"metadata":{"name":"cp","labels":{"node-role.kubernetes.io/control-plane":"true"}},
           "spec":{"taints":[{"key":"k","effect":"NoSchedule"}],"podCIDRs":["10.42.0.0/24"]}}]}"#;
        let nodes = parse_nodes(json).unwrap();
        assert_eq!(nodes[0].name, "cp");
        assert!(nodes[0].control_plane);
        assert_eq!(nodes[0].taints[0].effect, "NoSchedule");
        assert_eq!(nodes[0].pod_cidrs, ["10.42.0.0/24"]);
        assert_eq!(nodes[1].label("provider"), Some("hetzner"));
    }

    #[test]
    fn the_workspace_pods_are_in_the_ranges_of_their_zones_nodes() {
        let node = |zone: Option<&str>, cidrs: &[&str]| Node {
            labels: zone
                .map(|z| (ZONE_LABEL.to_string(), z.to_string()))
                .into_iter()
                .collect(),
            pod_cidrs: cidrs.iter().map(|c| c.to_string()).collect(),
            ..Node::default()
        };
        let mut cluster = Cluster {
            nodes: vec![
                node(None, &["10.42.0.0/24"]),
                node(Some("ci"), &["10.42.1.0/24"]),
                node(Some(ZONE_INGRESS), &["10.42.2.0/24"]),
            ],
            ..Cluster::default()
        };
        assert!(cluster.workspace_pod_cidrs().is_empty());
        let workspace = node(Some(ZONE_WORKSPACE), &["10.42.3.0/24", "fd42:3::/64"]);
        cluster.nodes.push(workspace);
        assert_eq!(
            cluster.workspace_pod_cidrs(),
            ["10.42.3.0/24", "fd42:3::/64"]
        );
    }

    #[test]
    fn reads_the_default_storage_class() {
        let json = r#"{"items":[{"metadata":{"name":"local-path","annotations":
          {"storageclass.kubernetes.io/is-default-class":"true"}},"provisioner":"rancher.io/local-path"}]}"#;
        let classes = parse_storage_classes(json).unwrap();
        assert!(classes[0].default);
    }
}
