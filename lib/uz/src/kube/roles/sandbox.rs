// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `sandbox`: the gVisor RuntimeClasses (#30), so the pods that take
//! connections straight from the internet - the Envoys, Stalwart and
//! PowerDNS - run on gVisor's kernel, not the node's.
//!
//! Every node's `uzcoded` puts gVisor in k3s's containerd as two runtimes
//! and labels its node with each one's label once containerd has it (its
//! `sandbox` module):
//!
//! * [`CLASS`] (`runsc`, label [`LABEL`]): the pod's network runs on
//!   gVisor's own stack too. The Envoys run on it.
//! * [`HOSTNET_CLASS`] (`runsc-hostnet`, label [`HOSTNET_LABEL`]): the
//!   pod's sockets are the host kernel's, in the pod's own network
//!   namespace. PowerDNS and Stalwart run on it: `uz` reaches their APIs
//!   with `kubectl port-forward` on the pod's loopback (`uz dns`, `uz mail
//!   configure`, `mail/install`), and containerd forwards into the pod's
//!   network namespace, which a netstack sandbox doesn't listen in. Their
//!   programs - what parses the mail and the queries - still run on
//!   gVisor's kernel.
//!
//! * [`WORKSPACE_CLASS`] (`runsc-workspace`, label [`WORKSPACE_LABEL`]):
//!   gVisor's network stack, as [`CLASS`], and setuid binaries take effect
//!   in it (`allow-suid`), so `sudo` works. The workspaces run on it once
//!   their nodes have it (`workspace_spec`, #234); nothing else does. A
//!   controller's `uzcoded` makes this one itself where it's missing, for
//!   the clusters that never run `uz kube sync` (#323).
//!
//! Each RuntimeClass only schedules onto nodes with its label, so a pod
//! asking for it never lands where it can't start.
//!
//! The services right behind the edge, which parse what internet clients
//! send through it, run on gVisor too (#236):
//!
//! * Forgejo on [`HOSTNET_CLASS`] ([`Settings::forgejo_class`]): `uz
//!   forward forgejo` reaches its web port with `kubectl port-forward`,
//!   which the chart keeps on its Service for that. Git, the markdown
//!   renderer, uploads and the rest of Forgejo run on gVisor's kernel; its
//!   sockets are the host's, and only the Envoys' connections (through its
//!   gate) and its own outgoing ones (mail, the issuer) use them.
//! * The registry on [`CLASS`] ([`Settings::registry_class`]): nothing
//!   reaches it but the Envoys, through its gate; its Service has the
//!   gate's port alone, so a port-forward has nothing to talk to (`uz
//!   forward` goes over `kubectl exec` for such pods).
//! * The console, its API and IAM on [`CLASS`] ([`Settings::console_class`],
//!   [`Settings::iam_class`], #237): the pages, the API, and IAM's login
//!   page and OpenID Connect issuer. Nothing port-forwards to them either:
//!   their Services have the gates' ports, and the API's own one, which
//!   only the console's pods call.
//! * RustFS on [`HOSTNET_CLASS`] ([`Settings::rustfs_class`], #240): the
//!   S3 API behind archive.uzcode.ai and the compile caches. `uz forward
//!   rustfs`, `uz fs`, `uz ci` and obs's dashboards task reach its S3 API
//!   (and the console) with `kubectl port-forward`.
//! * clusterlean.com and its contact form on [`CLASS`]
//!   ([`Settings::clusterlean_class`], #240): its Service has the gate's
//!   port alone, and the form's mail leaves through the site's caller gate
//!   in its own pod.
//! * The sites that are only pages ([`static_site`](super::static_site)) on
//!   [`CLASS`], as the Envoys ([`Settings::class`]).
//!
//! * `sandbox/runtime_class`: the RuntimeClasses. The edge roles run their
//!   pods with them ([`Settings::class`], [`Settings::hostnet_class`]) once
//!   every node carries the label: a node without it would get no Envoy
//!   (a DaemonSet keeps off it), and PowerDNS or Stalwart pinned to it by
//!   their volume couldn't start. Until then they stay on runc, and this
//!   task names the nodes. A cluster whose nodes all get a new `uzcoded`
//!   moves over on the next sync.
//!
//!   It puts the admission policy [`POLICY`] on the cluster too ([`policy`],
//!   #238), so they stay there: in a namespace labelled
//!   [`NAMESPACE_LABEL`]`=`[`REQUIRED`], a new pod not on a gVisor
//!   RuntimeClass is refused, whoever makes it - a role that lost its
//!   class, a new chart, a hand-made pod. Each role labels its own
//!   namespace ([`label`]) while its pods run on gVisor, from the same
//!   decision that names their class, and takes the label off when they
//!   go back to runc (a `false` below, or a node without gVisor): the
//!   Envoys', `dns`, `mail`, `forgejo`, `registry`, `console`, `iam`,
//!   `rustfs`, `clusterlean`, the static sites', `workspace` and `ci`. A pod there that takes nothing from the internet
//!   carries [`EXEMPT`] ([`exempt`]): the console's and IAM's Postgres,
//!   the Envoy Gateway controller and its certificate job, `uz kube volume
//!   move`'s copy pods, `uz kube heal`'s stand-in CI jobs.
//!
//! * `sandbox/report` (#241): what the policy can't hold, since it only
//!   sees new pods: a pod running in a namespace labelled
//!   [`NAMESPACE_LABEL`]`=`[`REQUIRED`] off gVisor (started before the
//!   label or the policy, or let through while the binding was off), and a
//!   node of the internet-facing or untrusted zones - every node but the
//!   controllers - whose `uzcoded` hasn't put gVisor in its containerd yet
//!   ([`LABEL`], [`HOSTNET_LABEL`], and [`WORKSPACE_LABEL`] in the
//!   workspace zone). Such a node sends every role back to runc and takes
//!   the label off its namespace, so the pods there aren't reported. It
//!   changes nothing and fails while there is one, so `uz kube sync -C -t
//!   sandbox` names them. It runs after the roles that put pods there.
//!
//! On by default since #233, which ran the edge on core this way: the
//! sites, DNS over UDP and TCP, mail on every port, `uz dns` and `uz mail
//! configure`. Before #232 a pod on gVisor didn't survive a restart of k3s
//! on its node (containerd couldn't find the shim on PATH, lost the
//! containers, and the kubelet started them again in the old sandbox),
//! which took core's edge down (#30); uzcoded now links the shim onto k3s's
//! PATH before it labels the node. The RuntimeClasses are made either way.
//!
//! What it costs, on core (#233): the Envoys spend about five times the CPU
//! of runc per request (a fifth of a core idle, from a few percent), and a
//! new connection takes a few milliseconds more (DNS over TCP and the mail
//! greetings about twice as long, 30 ms more at most).
//!
//! Variables (`-e` or the user config):
//!
//! * `gvisor`: `false` keeps the edge pods on runc (at the top level for
//!   all clusters, or under `kube.<context>` for one); default `true`.
//! * `forgejo_gvisor`, `registry_gvisor`, `console_gvisor`, `iam_gvisor`,
//!   `rustfs_gvisor`, `clusterlean_gvisor`, `vaultwarden_gvisor`: `false`
//!   keeps Forgejo, the registry, the console (with its API), IAM, RustFS,
//!   clusterlean.com or the vault on runc (default: `gvisor`'s value).

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cluster::{Cluster, Node, ZONE_LABEL};
use crate::kube::remote::kubectl_json;
use crate::kube::{apply, var};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::sync::Arc;

/// The RuntimeClass the Envoys name: gVisor, network and all.
pub const CLASS: &str = "gvisor";
/// The runtime in k3s's containerd, which `uzcoded` adds.
pub const HANDLER: &str = "runsc";
/// The label of a node whose containerd has [`HANDLER`], which its
/// `uzcoded` sets (`uz_daemon::daemon::sandbox::RUNTIMES`, the same names).
pub const LABEL: &str = "uzcode.ai/gvisor";
/// The RuntimeClass PowerDNS and Stalwart name: gVisor with the host
/// kernel's sockets, so `kubectl port-forward` reaches them.
pub const HOSTNET_CLASS: &str = "gvisor-hostnet";
pub const HOSTNET_HANDLER: &str = "runsc-hostnet";
pub const HOSTNET_LABEL: &str = "uzcode.ai/gvisor-hostnet";
/// The RuntimeClass the workspaces name: gVisor's network stack, with
/// setuid binaries.
pub const WORKSPACE_CLASS: &str = "gvisor-workspace";
pub const WORKSPACE_LABEL: &str = "uzcode.ai/gvisor-workspace";
/// The task the edge roles' pods wait for.
pub const READY: &str = "sandbox/runtime_class";
/// The admission policy (and its binding) that keeps the pods of a
/// namespace labelled [`NAMESPACE_LABEL`]`=`[`REQUIRED`] on gVisor
/// ([`policy`]).
pub const POLICY: &str = "uzcode-sandbox";
/// The label: on a namespace, [`REQUIRED`] has [`POLICY`] refuse its pods
/// that aren't on gVisor; on a pod, [`EXEMPT`] lets one through there.
pub use workspace_spec::{SANDBOX_LABEL as NAMESPACE_LABEL, SANDBOX_REQUIRED as REQUIRED};
/// The value of [`NAMESPACE_LABEL`] on a pod that takes nothing from the
/// internet in a namespace that requires gVisor: the console's and IAM's
/// Postgres, the Envoy Gateway controller, a volume's copy pods.
pub const EXEMPT: &str = "exempt";

/// What the user decided, and what the nodes have.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// `gvisor`: the edge pods run on gVisor.
    pub wanted: bool,
    /// `forgejo_gvisor`: Forgejo runs on gVisor.
    pub forgejo: bool,
    /// `registry_gvisor`: the registry runs on gVisor.
    pub registry: bool,
    /// `console_gvisor`: the console and its API run on gVisor.
    pub console: bool,
    /// `iam_gvisor`: IAM runs on gVisor.
    pub iam: bool,
    /// `rustfs_gvisor`: RustFS runs on gVisor.
    pub rustfs: bool,
    /// `clusterlean_gvisor`: clusterlean.com runs on gVisor.
    pub clusterlean: bool,
    /// `vaultwarden_gvisor`: the password vault runs on gVisor.
    pub vaultwarden: bool,
    /// The nodes without [`LABEL`]: their containerd has no gVisor yet.
    pub missing: Vec<String>,
    /// The nodes without [`HOSTNET_LABEL`].
    pub missing_hostnet: Vec<String>,
    /// How many nodes the cluster has.
    pub nodes: usize,
}

impl Settings {
    pub fn load(vars: &Vars, cluster: &Cluster) -> Result<Settings> {
        let without = |label: &str| {
            cluster
                .nodes
                .iter()
                .filter(|n| n.label(label) != Some("true"))
                .map(|n| n.name.clone())
                .collect()
        };
        let wanted = var(vars, "gvisor")?.unwrap_or(true);
        Ok(Settings {
            wanted,
            forgejo: var(vars, "forgejo_gvisor")?.unwrap_or(wanted),
            registry: var(vars, "registry_gvisor")?.unwrap_or(wanted),
            console: var(vars, "console_gvisor")?.unwrap_or(wanted),
            iam: var(vars, "iam_gvisor")?.unwrap_or(wanted),
            rustfs: var(vars, "rustfs_gvisor")?.unwrap_or(wanted),
            clusterlean: var(vars, "clusterlean_gvisor")?.unwrap_or(wanted),
            vaultwarden: var(vars, "vaultwarden_gvisor")?.unwrap_or(wanted),
            missing: without(LABEL),
            missing_hostnet: without(HOSTNET_LABEL),
            nodes: cluster.nodes.len(),
        })
    }

    /// The RuntimeClass the Envoys run with: [`CLASS`] when it's wanted
    /// and every node has it, else none (runc).
    pub fn class(&self) -> Option<String> {
        self.ready(self.wanted, &self.missing)
            .then(|| CLASS.to_string())
    }

    /// The RuntimeClass PowerDNS and Stalwart run with: [`HOSTNET_CLASS`]
    /// when it's wanted and every node has it, else none (runc).
    pub fn hostnet_class(&self) -> Option<String> {
        self.ready(self.wanted, &self.missing_hostnet)
            .then(|| HOSTNET_CLASS.to_string())
    }

    /// The RuntimeClass Forgejo runs with: [`HOSTNET_CLASS`], so `uz
    /// forward forgejo` still reaches it, when `forgejo_gvisor` and every
    /// node has it, else none (runc).
    pub fn forgejo_class(&self) -> Option<String> {
        self.ready(self.forgejo, &self.missing_hostnet)
            .then(|| HOSTNET_CLASS.to_string())
    }

    /// The RuntimeClass the registry runs with: [`CLASS`] when
    /// `registry_gvisor` and every node has it, else none (runc).
    pub fn registry_class(&self) -> Option<String> {
        self.ready(self.registry, &self.missing)
            .then(|| CLASS.to_string())
    }

    /// The RuntimeClass the console and its API run with: [`CLASS`] when
    /// `console_gvisor` and every node has it, else none (runc).
    pub fn console_class(&self) -> Option<String> {
        self.ready(self.console, &self.missing)
            .then(|| CLASS.to_string())
    }

    /// The RuntimeClass IAM runs with: [`CLASS`] when `iam_gvisor` and
    /// every node has it, else none (runc).
    pub fn iam_class(&self) -> Option<String> {
        self.ready(self.iam, &self.missing)
            .then(|| CLASS.to_string())
    }

    /// The RuntimeClass RustFS runs with: [`HOSTNET_CLASS`], so `uz
    /// forward rustfs`, `uz fs` and the others still reach its S3 API,
    /// when `rustfs_gvisor` and every node has it, else none (runc).
    pub fn rustfs_class(&self) -> Option<String> {
        self.ready(self.rustfs, &self.missing_hostnet)
            .then(|| HOSTNET_CLASS.to_string())
    }

    /// The RuntimeClass clusterlean.com runs with: [`CLASS`] when
    /// `clusterlean_gvisor` and every node has it, else none (runc).
    pub fn clusterlean_class(&self) -> Option<String> {
        self.ready(self.clusterlean, &self.missing)
            .then(|| CLASS.to_string())
    }

    /// The RuntimeClass the password vault runs with: [`CLASS`] when
    /// `vaultwarden_gvisor` and every node has it, else none (runc).
    pub fn vaultwarden_class(&self) -> Option<String> {
        self.ready(self.vaultwarden, &self.missing)
            .then(|| CLASS.to_string())
    }

    fn ready(&self, wanted: bool, missing: &[String]) -> bool {
        wanted && self.nodes > 0 && missing.is_empty()
    }

    /// The RuntimeClasses, each onto the nodes with its runtime only.
    pub fn manifest() -> Value {
        let class = |name: &str, handler: &str, label: &str| {
            json!({
                "apiVersion": "node.k8s.io/v1",
                "kind": "RuntimeClass",
                "metadata": {"name": name},
                "handler": handler,
                "scheduling": {"nodeSelector": {label: "true"}},
            })
        };
        json!({"apiVersion": "v1", "kind": "List", "items": [
            class(CLASS, HANDLER, LABEL),
            class(HOSTNET_CLASS, HOSTNET_HANDLER, HOSTNET_LABEL),
            // As a controller's uzcoded makes it where no sync ever runs.
            workspace_spec::class_manifest(),
        ]})
    }
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>, vars: &Vars) -> Result<Arc<Settings>> {
    let settings = Arc::new(Settings::load(vars, cluster)?);
    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            READY,
            "Make the gvisor RuntimeClasses, and keep the internet's pods on them",
        )
        .tags(&["sandbox", "security"])
        .run(move |ctx| async move {
            let outcome = apply(&ctx, &c, &Settings::manifest().to_string())
                .await?
                .and(apply(&ctx, &c, &policy().to_string()).await?);
            for (wanted, var, pods) in [
                (s.wanted, "gvisor", "the edge pods"),
                (s.forgejo, "forgejo_gvisor", "Forgejo"),
                (s.registry, "registry_gvisor", "the registry"),
                (s.console, "console_gvisor", "the console and its API"),
                (s.iam, "iam_gvisor", "IAM"),
                (s.rustfs, "rustfs_gvisor", "RustFS"),
                (s.clusterlean, "clusterlean_gvisor", "clusterlean.com"),
                (s.vaultwarden, "vaultwarden_gvisor", "the vault"),
            ] {
                if !wanted {
                    ctx.note(&format!("{var} is false: {pods} run on runc"));
                }
            }
            for (wanted, class, label, missing, pods) in [
                (s.wanted, CLASS, LABEL, &s.missing, "the Envoys"),
                (
                    s.wanted,
                    HOSTNET_CLASS,
                    HOSTNET_LABEL,
                    &s.missing_hostnet,
                    "Stalwart and PowerDNS",
                ),
                (
                    s.forgejo,
                    HOSTNET_CLASS,
                    HOSTNET_LABEL,
                    &s.missing_hostnet,
                    "Forgejo",
                ),
                (s.registry, CLASS, LABEL, &s.missing, "the registry"),
                (
                    s.console,
                    CLASS,
                    LABEL,
                    &s.missing,
                    "the console and its API",
                ),
                (s.iam, CLASS, LABEL, &s.missing, "IAM"),
                (
                    s.rustfs,
                    HOSTNET_CLASS,
                    HOSTNET_LABEL,
                    &s.missing_hostnet,
                    "RustFS",
                ),
                (s.clusterlean, CLASS, LABEL, &s.missing, "clusterlean.com"),
                (s.vaultwarden, CLASS, LABEL, &s.missing, "the vault"),
            ] {
                if !wanted {
                    continue;
                }
                if missing.is_empty() {
                    ctx.note(&format!("every node has {class}: {pods} run on it"));
                } else {
                    ctx.note(&format!(
                        "{pods} stay on runc until every node's uzcoded has {class} ({label}); \
                         not yet: {}",
                        missing.join(", ")
                    ));
                }
            }
            Ok(outcome)
        }),
    );
    let c = cluster.clone();
    plan.add(
        Task::new(
            "sandbox/report",
            "Report pods off gVisor where it's required, and nodes without it",
        )
        .tags(&["sandbox", "security"])
        .after(SANDBOXED_ROLES.map(|r| format!("{r}/*")))
        .run(move |ctx| async move { report(&ctx, &c).await }),
    );
    Ok(settings)
}

/// The roles that label their namespace [`REQUIRED`] and put pods there:
/// `sandbox/report` runs after them.
const SANDBOXED_ROLES: [&str; 13] = [
    "envoy_gateway",
    "forgejo",
    "registry",
    "rustfs",
    "console",
    "iam",
    "clusterlean",
    "static_site",
    "vaultwarden",
    "mail",
    "dns",
    "workspace",
    "ci",
];

async fn report(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let selector = format!("{NAMESPACE_LABEL}={REQUIRED}");
    let namespaces =
        kubectl_json(&cluster.context, &["get", "namespaces", "-l", &selector]).await?;
    let names: Vec<String> = namespaces["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n["metadata"]["name"].as_str().map(String::from))
        .collect();
    let pods = if names.is_empty() {
        json!({"items": []})
    } else {
        kubectl_json(&cluster.context, &["get", "pods", "-A"]).await?
    };
    let off = pods_off_gvisor(&names, &pods);
    let bare = nodes_without_gvisor(&cluster.nodes);
    if off.is_empty() && bare.is_empty() {
        ctx.note(&format!(
            "every pod in {} runs on gVisor or is exempt; every node outside the \
             controllers has gVisor",
            if names.is_empty() {
                "no namespace (none requires it)".to_string()
            } else {
                names.join(", ")
            }
        ));
        return Ok(Outcome::Ok);
    }
    let mut problems = Vec::new();
    if !off.is_empty() {
        problems.push(format!(
            "pods off gVisor where {selector} (from before the policy; delete them \
             so their owner makes them again on gVisor):\n  - {}",
            off.join("\n  - ")
        ));
    }
    if !bare.is_empty() {
        problems.push(format!(
            "nodes without gVisor, which keep the roles on runc (their uzcoded \
             hasn't put it in containerd):\n  - {}",
            bare.join("\n  - ")
        ));
    }
    bail!("{}", problems.join("\n"))
}

/// The pods running in `namespaces` (those labelled [`REQUIRED`]) on no
/// gVisor RuntimeClass, as `namespace/name (class)`, but those labelled
/// [`EXEMPT`] and those done or going.
fn pods_off_gvisor(namespaces: &[String], pods: &Value) -> Vec<String> {
    let mut off: Vec<String> = pods["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| {
            let m = &p["metadata"];
            let ns = m["namespace"].as_str().unwrap_or_default();
            let class = p["spec"]["runtimeClassName"].as_str();
            namespaces.iter().any(|n| n == ns)
                && m["labels"][NAMESPACE_LABEL] != EXEMPT
                && m.get("deletionTimestamp").is_none()
                && !matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed"))
                && !class.is_some_and(|c| [CLASS, HOSTNET_CLASS, WORKSPACE_CLASS].contains(&c))
        })
        .map(|p| {
            format!(
                "{}/{} ({})",
                p["metadata"]["namespace"].as_str().unwrap_or_default(),
                p["metadata"]["name"].as_str().unwrap_or_default(),
                p["spec"]["runtimeClassName"].as_str().unwrap_or("runc"),
            )
        })
        .collect();
    off.sort();
    off
}

/// The nodes of the internet-facing and untrusted zones (every node but
/// the controllers) without a runtime their pods need, as `node (zone):
/// label, ...`: [`LABEL`] and [`HOSTNET_LABEL`] everywhere, and
/// [`WORKSPACE_LABEL`] in the workspace zone.
fn nodes_without_gvisor(nodes: &[Node]) -> Vec<String> {
    nodes
        .iter()
        .filter(|n| !n.control_plane)
        .filter_map(|n| {
            let zone = n.label(ZONE_LABEL);
            let mut needs = vec![LABEL, HOSTNET_LABEL];
            if zone == Some(workspace_spec::ZONE) {
                needs.push(WORKSPACE_LABEL);
            }
            let missing: Vec<&str> = needs
                .into_iter()
                .filter(|l| n.label(l) != Some("true"))
                .collect();
            (!missing.is_empty()).then(|| {
                format!(
                    "{} ({}): {}",
                    n.name,
                    zone.unwrap_or("no zone"),
                    missing.join(", ")
                )
            })
        })
        .collect()
}

/// Puts `class` on a pod spec, when there is one.
pub fn put_on(spec: &mut Value, class: Option<&str>) {
    if let Some(class) = class {
        spec["runtimeClassName"] = json!(class);
    }
}

/// `namespace`, labelled [`NAMESPACE_LABEL`]`=`[`REQUIRED`] when its pods
/// run on gVisor (`class`), so [`POLICY`] refuses one on runc there; left
/// without the label when they run on runc, so kubectl apply takes it off
/// again.
pub fn label(mut namespace: Value, class: Option<&str>) -> Value {
    if class.is_some() {
        namespace["metadata"]["labels"][NAMESPACE_LABEL] = json!(REQUIRED);
    }
    namespace
}

/// The labels of a pod in a namespace that requires gVisor which takes
/// nothing from the internet, so it may run on runc: [`EXEMPT`].
pub fn exempt() -> Value {
    json!({NAMESPACE_LABEL: EXEMPT})
}

/// The admission policy that keeps the internet-facing and untrusted pods
/// on gVisor (#238): in a namespace labelled [`NAMESPACE_LABEL`]`=`
/// [`REQUIRED`], a new pod runs on one of the gVisor RuntimeClasses, or it
/// is refused, unless it's labelled [`EXEMPT`] itself. Only new pods: a
/// pod's RuntimeClass doesn't change, and one running from before the
/// label keeps running.
pub fn policy() -> Value {
    let classes = [CLASS, HOSTNET_CLASS, WORKSPACE_CLASS];
    let quoted: Vec<String> = classes.iter().map(|c| format!("'{c}'")).collect();
    json!({"apiVersion": "v1", "kind": "List", "items": [
        {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": POLICY},
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {"resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["pods"],
                }]},
                "validations": [{
                    "expression": format!(
                        "has(object.spec.runtimeClassName) && object.spec.runtimeClassName in [{}]",
                        quoted.join(", ")
                    ),
                    "messageExpression": format!(
                        "'namespace ' + namespaceObject.metadata.name + ' takes pods on gVisor only \
                         ({NAMESPACE_LABEL}={REQUIRED}): runtimeClassName {}, or the pod labelled \
                         {NAMESPACE_LABEL}={EXEMPT} when it takes nothing from the internet'",
                        classes.join(", ")
                    ),
                }],
            },
        },
        {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": POLICY},
            "spec": {
                "policyName": POLICY,
                "validationActions": ["Deny"],
                "matchResources": {
                    "namespaceSelector": {"matchLabels": {NAMESPACE_LABEL: REQUIRED}},
                    "objectSelector": {"matchExpressions": [
                        {"key": NAMESPACE_LABEL, "operator": "NotIn", "values": [EXEMPT]},
                    ]},
                },
            },
        },
    ]})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(wanted: bool, missing: &[&str]) -> Settings {
        let missing: Vec<String> = missing.iter().map(|m| m.to_string()).collect();
        Settings {
            wanted,
            forgejo: wanted,
            registry: wanted,
            console: wanted,
            iam: wanted,
            rustfs: wanted,
            clusterlean: wanted,
            vaultwarden: wanted,
            missing: missing.clone(),
            missing_hostnet: missing,
            nodes: 3,
        }
    }

    #[test]
    fn the_edge_runs_on_gvisor_once_every_node_has_it() {
        assert_eq!(settings(true, &[]).class().as_deref(), Some("gvisor"));
        assert_eq!(
            settings(true, &[]).hostnet_class().as_deref(),
            Some("gvisor-hostnet")
        );
        assert_eq!(settings(true, &["workers-a"]).class(), None);
        assert_eq!(settings(true, &["workers-a"]).hostnet_class(), None);
        assert_eq!(settings(false, &[]).class(), None);
        assert_eq!(settings(false, &[]).hostnet_class(), None);
        assert_eq!(
            Settings {
                nodes: 0,
                ..settings(true, &[])
            }
            .class(),
            None
        );
        // A node from before the host-network runtime has the one only.
        let older = Settings {
            missing_hostnet: vec!["workers-a".into()],
            ..settings(true, &[])
        };
        assert_eq!(older.class().as_deref(), Some("gvisor"));
        assert_eq!(older.hostnet_class(), None);
    }

    #[test]
    fn forgejo_and_the_registry_follow_gvisor_unless_told_otherwise() {
        let on = settings(true, &[]);
        // Forgejo keeps the host's sockets, for `uz forward forgejo`.
        assert_eq!(on.forgejo_class().as_deref(), Some("gvisor-hostnet"));
        assert_eq!(on.registry_class().as_deref(), Some("gvisor"));
        let off = Settings {
            forgejo: false,
            ..settings(true, &[])
        };
        assert_eq!(off.forgejo_class(), None);
        assert_eq!(off.registry_class().as_deref(), Some("gvisor"));
        assert_eq!(off.class().as_deref(), Some("gvisor"));
        assert_eq!(settings(true, &["workers-a"]).forgejo_class(), None);
        assert_eq!(settings(true, &["workers-a"]).registry_class(), None);
        // Each on its own, with the edge on runc.
        let alone = Settings {
            registry: true,
            ..settings(false, &[])
        };
        assert_eq!(alone.class(), None);
        assert_eq!(alone.registry_class().as_deref(), Some("gvisor"));
        assert_eq!(alone.forgejo_class(), None);
    }

    #[test]
    fn the_console_and_iam_follow_gvisor_unless_told_otherwise() {
        let on = settings(true, &[]);
        // Nothing port-forwards to them: gVisor's network stack too.
        assert_eq!(on.console_class().as_deref(), Some("gvisor"));
        assert_eq!(on.iam_class().as_deref(), Some("gvisor"));
        let off = Settings {
            iam: false,
            ..settings(true, &[])
        };
        assert_eq!(off.iam_class(), None);
        assert_eq!(off.console_class().as_deref(), Some("gvisor"));
        assert_eq!(settings(true, &["workers-a"]).console_class(), None);
        assert_eq!(settings(true, &["workers-a"]).iam_class(), None);
        let alone = Settings {
            console: true,
            ..settings(false, &[])
        };
        assert_eq!(alone.class(), None);
        assert_eq!(alone.console_class().as_deref(), Some("gvisor"));
        assert_eq!(alone.iam_class(), None);
    }

    #[test]
    fn rustfs_and_clusterlean_follow_gvisor_unless_told_otherwise() {
        let on = settings(true, &[]);
        // uz port-forwards to RustFS's S3 API: the host's sockets.
        assert_eq!(on.rustfs_class().as_deref(), Some("gvisor-hostnet"));
        assert_eq!(on.clusterlean_class().as_deref(), Some("gvisor"));
        let off = Settings {
            rustfs: false,
            ..settings(true, &[])
        };
        assert_eq!(off.rustfs_class(), None);
        assert_eq!(off.clusterlean_class().as_deref(), Some("gvisor"));
        assert_eq!(settings(true, &["workers-a"]).rustfs_class(), None);
        assert_eq!(settings(true, &["workers-a"]).clusterlean_class(), None);
        let alone = Settings {
            clusterlean: true,
            ..settings(false, &[])
        };
        assert_eq!(alone.class(), None);
        assert_eq!(alone.clusterlean_class().as_deref(), Some("gvisor"));
        assert_eq!(alone.rustfs_class(), None);
    }

    #[test]
    fn each_runtime_class_only_schedules_onto_nodes_with_its_runtime() {
        let list = Settings::manifest();
        let items = list["items"].as_array().unwrap();
        let rc = |name: &str| {
            items
                .iter()
                .find(|i| i["metadata"]["name"] == name)
                .unwrap()
        };
        assert_eq!(rc("gvisor")["kind"], "RuntimeClass");
        assert_eq!(rc("gvisor")["handler"], "runsc");
        assert_eq!(
            rc("gvisor")["scheduling"]["nodeSelector"]["uzcode.ai/gvisor"],
            "true"
        );
        assert_eq!(rc("gvisor-hostnet")["handler"], "runsc-hostnet");
        assert_eq!(
            rc("gvisor-hostnet")["scheduling"]["nodeSelector"]["uzcode.ai/gvisor-hostnet"],
            "true"
        );
        assert_eq!(rc("gvisor-workspace")["handler"], "runsc-workspace");
        assert_eq!(
            rc("gvisor-workspace")["scheduling"]["nodeSelector"]["uzcode.ai/gvisor-workspace"],
            "true"
        );
    }

    #[test]
    fn a_namespace_requires_gvisor_while_its_pods_run_on_it() {
        let ns = || json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "dns"}});
        let on = label(ns(), Some("gvisor-hostnet"));
        assert_eq!(on["metadata"]["labels"]["uzcode.ai/sandbox"], "required");
        assert_eq!(on["metadata"]["name"], "dns");
        let off = label(ns(), None);
        assert!(off["metadata"].get("labels").is_none());
        // The labels it has stay.
        let zoned = json!({"metadata": {"name": "ci", "labels": {"uzcode.ai/zone": "ci"}}});
        let zoned = label(zoned, Some("gvisor"));
        assert_eq!(zoned["metadata"]["labels"]["uzcode.ai/zone"], "ci");
        assert_eq!(zoned["metadata"]["labels"]["uzcode.ai/sandbox"], "required");
    }

    #[test]
    fn the_policy_refuses_a_pod_off_gvisor_where_the_namespace_requires_it() {
        let list = policy();
        let items = list["items"].as_array().unwrap();
        let (policy, binding) = (&items[0], &items[1]);
        assert_eq!(policy["kind"], "ValidatingAdmissionPolicy");
        assert_eq!(policy["metadata"]["name"], POLICY);
        let rule = &policy["spec"]["matchConstraints"]["resourceRules"][0];
        assert_eq!(rule["resources"], json!(["pods"]));
        // A running pod's class doesn't change; only new ones are held.
        assert_eq!(rule["operations"], json!(["CREATE"]));
        let cel = policy["spec"]["validations"][0]["expression"]
            .as_str()
            .unwrap();
        for class in ["'gvisor'", "'gvisor-hostnet'", "'gvisor-workspace'"] {
            assert!(cel.contains(class), "{cel}");
        }
        assert!(cel.starts_with("has(object.spec.runtimeClassName)"));
        assert_eq!(binding["kind"], "ValidatingAdmissionPolicyBinding");
        assert_eq!(binding["spec"]["policyName"], POLICY);
        assert_eq!(binding["spec"]["validationActions"], json!(["Deny"]));
        let m = &binding["spec"]["matchResources"];
        assert_eq!(
            m["namespaceSelector"]["matchLabels"]["uzcode.ai/sandbox"],
            "required"
        );
        assert_eq!(
            m["objectSelector"]["matchExpressions"][0],
            json!({"key": "uzcode.ai/sandbox", "operator": "NotIn", "values": ["exempt"]})
        );
        assert_eq!(exempt(), json!({"uzcode.ai/sandbox": "exempt"}));
    }

    #[test]
    fn the_report_names_running_pods_off_gvisor_where_it_is_required() {
        let pod = |ns: &str, name: &str, class: Option<&str>, extra: Value| {
            let mut p = json!({
                "metadata": {"namespace": ns, "name": name},
                "spec": {},
                "status": {"phase": "Running"},
            });
            put_on(&mut p["spec"], class);
            for (k, v) in extra.as_object().unwrap() {
                let (part, key) = k.split_once('.').unwrap();
                p[part][key] = v.clone();
            }
            p
        };
        let pods = json!({"items": [
            pod("dns", "pdns-0", Some("gvisor-hostnet"), json!({})),
            pod("mail", "by-hand", None, json!({})),
            pod("mail", "old", Some("runc-ish"), json!({})),
            pod("workspace", "ws-a", Some("gvisor-workspace"), json!({})),
            pod("ci", "job", Some("gvisor"), json!({})),
            // Not required there.
            pod("obs", "prometheus-0", None, json!({})),
            // Exempt, done, or going.
            pod("console", "db-1", None, json!({"metadata.labels": {"uzcode.ai/sandbox": "exempt"}})),
            pod("ci", "done", None, json!({"status.phase": "Succeeded"})),
            pod("ci", "failed", None, json!({"status.phase": "Failed"})),
            pod("dns", "going", None, json!({"metadata.deletionTimestamp": "2026-01-01T00:00:00Z"})),
        ]});
        let required: Vec<String> = ["dns", "mail", "workspace", "ci", "console"]
            .map(String::from)
            .to_vec();
        assert_eq!(
            pods_off_gvisor(&required, &pods),
            vec!["mail/by-hand (runc)", "mail/old (runc-ish)"]
        );
        assert!(pods_off_gvisor(&[], &pods).is_empty());
    }

    #[test]
    fn the_report_names_nodes_outside_the_controllers_without_gvisor() {
        let node = |name: &str, zone: Option<&str>, labels: &[&str], control_plane: bool| Node {
            name: name.into(),
            control_plane,
            labels: labels
                .iter()
                .map(|l| (l.to_string(), "true".to_string()))
                .chain(zone.map(|z| (ZONE_LABEL.to_string(), z.to_string())))
                .collect(),
            ..Node::default()
        };
        let all = [LABEL, HOSTNET_LABEL, WORKSPACE_LABEL];
        let nodes = [
            node("controllers-a", None, &[], true),
            node("ingress-a", Some("ingress"), &[LABEL, HOSTNET_LABEL], false),
            node("ingress-b", Some("ingress"), &[LABEL], false),
            node(
                "workspace-a",
                Some("workspace"),
                &[LABEL, HOSTNET_LABEL],
                false,
            ),
            node("workspace-b", Some("workspace"), &all, false),
            node("ci-a", Some("ci"), &[], false),
            node("plain", None, &all, false),
        ];
        assert_eq!(
            nodes_without_gvisor(&nodes),
            vec![
                "ingress-b (ingress): uzcode.ai/gvisor-hostnet",
                "workspace-a (workspace): uzcode.ai/gvisor-workspace",
                "ci-a (ci): uzcode.ai/gvisor, uzcode.ai/gvisor-hostnet",
            ]
        );
    }

    #[test]
    fn a_pod_gets_the_class_only_when_there_is_one() {
        let mut spec = json!({});
        put_on(&mut spec, None);
        assert!(spec.get("runtimeClassName").is_none());
        put_on(&mut spec, Some("gvisor"));
        assert_eq!(spec["runtimeClassName"], "gvisor");
    }
}
