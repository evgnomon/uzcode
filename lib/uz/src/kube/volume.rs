// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Moving a volume's data to another location or provider (#106), for
//! `uz kube volume move`.
//!
//! A volume is bound to its place: a Hetzner Volume attaches only in its
//! location, an UpCloud storage only in its zone. So leaving a place moves
//! the data, not the disk:
//!
//! 1. A new claim is made in the new place (`<claim>-<location>`, in the
//!    class whose `allowedTopologies` name the location), kept with
//!    `helm.sh/resource-policy: keep`.
//! 2. Two pods copy the data while the app runs: one beside the app,
//!    serving the old volume read-only over rsync's daemon protocol (with
//!    a password of its own, and a NetworkPolicy that lets only the other
//!    pod in), and one in the new place, on the new claim, pulling. Passes
//!    repeat while each still takes long.
//! 3. The app is stopped (scaled to 0), the last changes are copied, and
//!    the claim's name is handed to the new volume: the old claim and the
//!    new one are deleted with their volumes kept (`Retain`), and the claim
//!    is made again, the same as before (its class, size, labels and
//!    helm's annotations, so a chart's next upgrade sees nothing changed),
//!    bound to the new volume. The workload never changes.
//! 4. The app is started again. The gap is the last copy and a restart.
//!
//! The old volume stays, released, until `--purge`. Each step leaves marks
//! on the objects ([`MOVE_OF`], [`REPLICAS_ANNOTATION`], [`CLAIM_ANNOTATION`])
//! so a run cut short anywhere is finished by running it again.

use serde_json::{Value, json};

/// On the volumes of a move (the old and the new) and on its temporary
/// claim: `namespace/claim` of the claim moved.
pub const MOVE_OF: &str = "uzcode.ai/move-of";
/// On the old volume: the volume its data went to.
pub const MOVED_TO: &str = "uzcode.ai/moved-to";
/// On the new volume: the volume its data came from.
pub const MOVED_FROM: &str = "uzcode.ai/moved-from";
/// On both volumes: when the move was made (RFC 3339).
pub const MOVED_AT: &str = "uzcode.ai/moved-at";
/// On the new volume, until it's bound under the claim's name: the claim
/// to make again ([`claim_again`]), as JSON.
pub const CLAIM_ANNOTATION: &str = "uzcode.ai/move-claim";
/// On the new volume, until it's bound: the reclaim policy it gets back.
pub const POLICY_ANNOTATION: &str = "uzcode.ai/move-reclaim-policy";
/// On a move's temporary claim: when its first copy began, by the
/// serving pod's clock (seconds since the epoch). A file the app changed
/// while a pass copied it can keep its size and time to the clock's tick,
/// so files changed since then are compared by content at the end
/// ([`recheck_script`]).
pub const SINCE_ANNOTATION: &str = "uzcode.ai/copy-since";
/// On a workload stopped for a move: the replicas it gets back.
pub const REPLICAS_ANNOTATION: &str = "uzcode.ai/move-replicas";
/// On what a move makes in the claim's namespace (its temporary claim,
/// copy pods, Secret and NetworkPolicy): the claim's name.
pub const COPY_LABEL: &str = "uzcode.ai/volume-move";
/// Which side of the copy a pod is: `from` or `to`.
pub const SIDE_LABEL: &str = "uzcode.ai/volume-move-side";
/// rsync, on Alpine, for every architecture.
pub const IMAGE: &str = "docker.io/instrumentisto/rsync-ssh:alpine3.23-r3";
/// The port the old volume is served on.
pub const PORT: u16 = 8730;
/// Where both pods mount their volume.
pub const MOUNT: &str = "/data";
/// The Secret key with the rsync password.
pub const PASSWORD_KEY: &str = "password";
/// The node label a volume pinned to one host names.
const HOST_LABEL: &str = "kubernetes.io/hostname";

fn list(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

/// `name` cut to a label value's 63 characters.
pub fn label_value(name: &str) -> String {
    let cut: String = name.chars().take(63).collect();
    cut.trim_end_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_string()
}

/// The names of what a move of `claim` makes: the temporary claim in
/// `location`, and the copy pods, Secret and NetworkPolicy.
pub fn temp_claim(claim: &str, location: &str) -> String {
    format!("{claim}-{location}")
}

pub fn copy_name(claim: &str, side: &str) -> String {
    let base = format!("move-{claim}");
    let base: String = base.chars().take(63 - side.len() - 1).collect();
    format!("{}-{side}", base.trim_end_matches('-'))
}

pub fn secret_name(claim: &str) -> String {
    let base: String = format!("move-{claim}").chars().take(63).collect();
    base.trim_end_matches('-').to_string()
}

/// Where a volume is: the label and value its node affinity asks for, like
/// `("csi.hetzner.cloud/location", "nbg1")`. `None` for a volume any node
/// reaches, or one pinned to a host.
pub fn place_of(pv: &Value) -> Option<(String, String)> {
    for term in list(&pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"]) {
        for e in list(&term["matchExpressions"]) {
            let key = text(&e, "key");
            if key == HOST_LABEL || text(&e, "operator") != "In" {
                continue;
            }
            if let Some(value) = e["values"][0].as_str() {
                return Some((key.to_string(), value.to_string()));
            }
        }
    }
    None
}

/// Whether the volume is pinned to one host (a local volume).
pub fn local(pv: &Value) -> bool {
    pv["spec"]["local"].is_object()
        || pv["spec"]["hostPath"].is_object()
        || list(&pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"])
            .iter()
            .any(|t| {
                list(&t["matchExpressions"])
                    .iter()
                    .any(|e| e["key"] == HOST_LABEL)
            })
}

/// The values a class's `allowedTopologies` let it put volumes in.
fn class_places(class: &Value) -> Vec<String> {
    list(&class["allowedTopologies"])
        .iter()
        .flat_map(|t| list(&t["matchLabelExpressions"]))
        .flat_map(|e| list(&e["values"]))
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

/// The storage class that puts new volumes in `location`: one whose
/// `allowedTopologies` name it, with the same provisioner as `provisioner`
/// first (the same provider), then one naming only that place.
pub fn class_for<'a>(classes: &'a [Value], location: &str, provisioner: &str) -> Option<&'a Value> {
    let mut found: Vec<&Value> = classes
        .iter()
        .filter(|c| class_places(c).iter().any(|p| p == location))
        .collect();
    found.sort_by_key(|c| {
        (
            text(c, "provisioner") != provisioner,
            class_places(c).len() != 1,
            c["metadata"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        )
    });
    found.first().copied()
}

/// Every place some storage class puts volumes in, for a message.
pub fn known_places(classes: &[Value]) -> Vec<String> {
    let mut all: Vec<String> = classes.iter().flat_map(class_places).collect();
    all.sort();
    all.dedup();
    all
}

/// Whether `node` is in a place `class` puts volumes in.
pub fn node_in_class(node: &Value, class: &Value) -> bool {
    let labels = &node["metadata"]["labels"];
    let terms = list(&class["allowedTopologies"]);
    terms.is_empty()
        || terms.iter().any(|t| {
            list(&t["matchLabelExpressions"]).iter().all(|e| {
                labels[text(e, "key")]
                    .as_str()
                    .is_some_and(|v| list(&e["values"]).iter().any(|x| x == v))
            })
        })
}

/// Whether one of a node selector's expressions holds for `labels`.
fn expression_holds(e: &Value, labels: &Value) -> bool {
    let have = labels[text(e, "key")].as_str();
    let values = list(&e["values"]);
    let any = |v: &str| values.iter().any(|x| x == v);
    match text(e, "operator") {
        "In" => have.is_some_and(any),
        "NotIn" => !have.is_some_and(any),
        "Exists" => have.is_some(),
        "DoesNotExist" => have.is_none(),
        "Gt" | "Lt" => {
            let (Some(have), Some(than)) = (
                have.and_then(|h| h.parse::<i64>().ok()),
                values
                    .first()
                    .and_then(|v| v.as_str())
                    .and_then(|v| v.parse::<i64>().ok()),
            ) else {
                return false;
            };
            if text(e, "operator") == "Gt" {
                have > than
            } else {
                have < than
            }
        }
        _ => false,
    }
}

/// Whether a pod with `spec` may run on `node`: Ready and schedulable, its
/// labels meet the pod's node selector and required node affinity, and the
/// pod tolerates the node's taints.
pub fn runs_on(spec: &Value, node: &Value) -> bool {
    let labels = &node["metadata"]["labels"];
    let ready = list(&node["status"]["conditions"])
        .iter()
        .any(|c| c["type"] == "Ready" && c["status"] == "True");
    if !ready || node["spec"]["unschedulable"] == true {
        return false;
    }
    if let Some(selector) = spec["nodeSelector"].as_object()
        && selector.iter().any(|(k, v)| labels[k] != *v)
    {
        return false;
    }
    let terms = list(
        &spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"],
    );
    if !terms.is_empty()
        && !terms.iter().any(|t| {
            list(&t["matchExpressions"])
                .iter()
                .all(|e| expression_holds(e, labels))
        })
    {
        return false;
    }
    let tolerations = list(&spec["tolerations"]);
    list(&node["spec"]["taints"])
        .iter()
        .filter(|t| matches!(text(t, "effect"), "NoSchedule" | "NoExecute"))
        .all(|taint| {
            tolerations.iter().any(|tol| {
                let exists = text(tol, "operator") == "Exists";
                let key_ok = if text(tol, "key").is_empty() {
                    exists
                } else {
                    text(tol, "key") == text(taint, "key")
                };
                let value_ok = exists || text(tol, "value") == text(taint, "value");
                let effect_ok =
                    text(tol, "effect").is_empty() || text(tol, "effect") == text(taint, "effect");
                key_ok && value_ok && effect_ok
            })
        })
}

/// What writes to the claim, and so is stopped for the last copy.
#[derive(Debug, Clone, PartialEq)]
pub struct Workload {
    /// `Deployment` or `StatefulSet`.
    pub kind: String,
    pub name: String,
    /// The replicas it runs now.
    pub replicas: i64,
    /// The replicas it gets back after the move: what it had before a
    /// move stopped it ([`REPLICAS_ANNOTATION`]), else what it has.
    pub restore: i64,
    /// Its pod template's spec.
    pub spec: Value,
}

impl Workload {
    /// `deployment/forgejo`, as kubectl takes it.
    pub fn id(&self) -> String {
        format!("{}/{}", self.kind.to_lowercase(), self.name)
    }

    /// Whether a move stopped it and hasn't started it again.
    pub fn stopped_by_move(&self) -> bool {
        self.replicas == 0 && self.restore > 0
    }
}

fn mounts(spec: &Value, claim: &str) -> bool {
    list(&spec["volumes"])
        .iter()
        .any(|v| v["persistentVolumeClaim"]["claimName"] == claim)
}

/// Whether StatefulSet `sts` makes `claim` from one of its templates
/// (`<template>-<sts>-<ordinal>`).
fn templated(sts: &Value, claim: &str) -> bool {
    let name = sts["metadata"]["name"].as_str().unwrap_or_default();
    list(&sts["spec"]["volumeClaimTemplates"]).iter().any(|t| {
        let t = t["metadata"]["name"].as_str().unwrap_or_default();
        claim
            .strip_prefix(&format!("{t}-{name}-"))
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
    })
}

fn finished(pod: &Value) -> bool {
    matches!(
        pod["status"]["phase"].as_str(),
        Some("Succeeded" | "Failed")
    )
}

/// The one workload writing to `claim`, from the Deployments,
/// StatefulSets, ReplicaSets and pods of its namespace: `Ok(None)` when
/// nothing uses it, `Err` saying why the app can't be stopped for the
/// last copy (more than one writer, or one nothing restarts).
pub fn writer(
    claim: &str,
    deployments: &[Value],
    statefulsets: &[Value],
    replicasets: &[Value],
    pods: &[Value],
) -> Result<Option<Workload>, String> {
    let make = |kind: &str, w: &Value| {
        let replicas = w["spec"]["replicas"].as_i64().unwrap_or(1);
        let restore = w["metadata"]["annotations"][REPLICAS_ANNOTATION]
            .as_str()
            .and_then(|r| r.parse().ok())
            .filter(|_| replicas == 0)
            .unwrap_or(replicas);
        Workload {
            kind: kind.to_string(),
            name: w["metadata"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            replicas,
            restore,
            spec: w["spec"]["template"]["spec"].clone(),
        }
    };
    let mut found: Vec<Workload> = deployments
        .iter()
        .filter(|d| mounts(&d["spec"]["template"]["spec"], claim))
        .map(|d| make("Deployment", d))
        .collect();
    found.extend(
        statefulsets
            .iter()
            .filter(|s| mounts(&s["spec"]["template"]["spec"], claim) || templated(s, claim))
            .map(|s| make("StatefulSet", s)),
    );
    // The Deployment a ReplicaSet belongs to.
    let deployment_of = |rs: &str| {
        replicasets
            .iter()
            .find(|r| r["metadata"]["name"] == rs)
            .and_then(|r| {
                list(&r["metadata"]["ownerReferences"])
                    .into_iter()
                    .find(|o| o["kind"] == "Deployment")
            })
            .and_then(|o| o["name"].as_str().map(str::to_string))
    };
    for pod in pods.iter().filter(|p| !finished(p)) {
        // A move's own copy pods, left by one cut short, are no writers.
        if !mounts(&pod["spec"], claim) || pod["metadata"]["labels"][COPY_LABEL].is_string() {
            continue;
        }
        let pod_name = pod["metadata"]["name"].as_str().unwrap_or_default();
        let owner = list(&pod["metadata"]["ownerReferences"])
            .into_iter()
            .find(|o| o["controller"] == true);
        let owned = owner.as_ref().and_then(|o| match o["kind"].as_str()? {
            "ReplicaSet" => Some((
                "Deployment".to_string(),
                deployment_of(o["name"].as_str()?)?,
            )),
            kind => Some((kind.to_string(), o["name"].as_str()?.to_string())),
        });
        let known = owned
            .as_ref()
            .is_some_and(|(kind, name)| found.iter().any(|w| &w.kind == kind && &w.name == name));
        if !known {
            let by = match (&owned, &owner) {
                (Some((kind, name)), _) => format!(" of {}/{name}", kind.to_lowercase()),
                (None, Some(o)) => {
                    format!(" of {}/{}", text(o, "kind").to_lowercase(), text(o, "name"))
                }
                (None, None) => String::new(),
            };
            return Err(format!(
                "pod {pod_name}{by} writes to it too, and only a Deployment or StatefulSet can \
                 be stopped and started again for the last copy; stop it and run the move again"
            ));
        }
    }
    match found.as_slice() {
        [] => Ok(None),
        [one] if one.restore > 1 => Err(
            if one.kind == "StatefulSet" && templated_any(statefulsets, one, claim) {
                format!(
                    "{} runs {} pods, and this claim is one of theirs: stopping it for the last copy \
                 stops them all. Scale it to 1 first, or move the data its own way",
                    one.id(),
                    one.restore
                )
            } else {
                format!(
                    "{} runs {} copies on it, more than one writer: it can't be stopped for one \
                 moment of the last copy without stopping them all, and a claim more than one \
                 node writes is no single volume to move. Scale it to 1 first",
                    one.id(),
                    one.restore
                )
            },
        ),
        [one] => Ok(Some(one.clone())),
        more => Err(format!(
            "more than one writer: {} all mount it, so no single app can be stopped for the \
             last copy; stop all but one and run the move again",
            more.iter().map(Workload::id).collect::<Vec<_>>().join(", ")
        )),
    }
}

fn templated_any(statefulsets: &[Value], w: &Workload, claim: &str) -> bool {
    statefulsets
        .iter()
        .any(|s| s["metadata"]["name"] == w.name.as_str() && templated(s, claim))
}

/// The claim made again under its own name, bound to `pv`: the old one's
/// name, labels, annotations (helm's among them), class, size, access
/// modes and volume mode, without what binding added to it.
pub fn claim_again(old: &Value, pv: &str) -> Value {
    let meta = &old["metadata"];
    let mut annotations = meta["annotations"].as_object().cloned().unwrap_or_default();
    annotations.retain(|k, _| {
        !k.starts_with("pv.kubernetes.io/")
            && !k.starts_with("volume.kubernetes.io/")
            && !k.starts_with("volume.beta.kubernetes.io/")
    });
    let spec = &old["spec"];
    let mut new_spec = json!({
        "accessModes": spec["accessModes"],
        "resources": spec["resources"],
        "volumeName": pv,
    });
    for key in ["storageClassName", "volumeMode"] {
        if !spec[key].is_null() {
            new_spec[key] = spec[key].clone();
        }
    }
    let mut new_meta = json!({
        "name": meta["name"],
        "namespace": meta["namespace"],
        "annotations": annotations,
    });
    if meta["labels"].is_object() {
        new_meta["labels"] = meta["labels"].clone();
    }
    json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": new_meta,
        "spec": new_spec,
    })
}

/// The temporary claim in the new place: as big as the old volume, in
/// `class`, kept by helm.
pub fn new_claim(
    namespace: &str,
    claim: &str,
    location: &str,
    class: &str,
    old_claim: &Value,
    size: &str,
) -> Value {
    let mut spec = json!({
        "accessModes": old_claim["spec"]["accessModes"],
        "storageClassName": class,
        "resources": {"requests": {"storage": size}},
    });
    if !old_claim["spec"]["volumeMode"].is_null() {
        spec["volumeMode"] = old_claim["spec"]["volumeMode"].clone();
    }
    json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": temp_claim(claim, location),
            "namespace": namespace,
            "labels": {COPY_LABEL: label_value(claim)},
            "annotations": {
                "helm.sh/resource-policy": "keep",
                MOVE_OF: format!("{namespace}/{claim}"),
            },
        },
        "spec": spec,
    })
}

/// Who the copy runs as: root, keeping every file's owner, unless the
/// namespace enforces Pod Security `restricted`; then the app's own user,
/// who owns its files.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RunAs {
    Root,
    User(u32),
}

impl RunAs {
    /// From the namespace's Pod Security level and the app's pod spec.
    pub fn of(namespace: &Value, spec: Option<&Value>) -> Result<RunAs, String> {
        let level = namespace["metadata"]["labels"]["pod-security.kubernetes.io/enforce"]
            .as_str()
            .unwrap_or_default();
        if level != "restricted" {
            return Ok(RunAs::Root);
        }
        let uid = spec.and_then(|s| {
            s["securityContext"]["runAsUser"].as_u64().or_else(|| {
                list(&s["containers"])
                    .iter()
                    .find_map(|c| c["securityContext"]["runAsUser"].as_u64())
            })
        });
        match uid {
            Some(uid) => Ok(RunAs::User(uid as u32)),
            None => Err(
                "its namespace enforces Pod Security restricted, so the copy can't run as root, \
                 and the app's pods don't say which user they run as (runAsUser), who'd own the \
                 copied files"
                    .into(),
            ),
        }
    }

    fn security(&self) -> (Value, Value) {
        match self {
            RunAs::Root => (json!({}), json!({})),
            RunAs::User(uid) => (super::restricted_pod(*uid), super::restricted_container()),
        }
    }
}

/// Where the app's pods may go, for a copy pod in the same place: its node
/// selector, node affinity and tolerations.
fn placement(pod: &mut Value, spec: Option<&Value>) {
    let Some(spec) = spec else { return };
    if spec["nodeSelector"].is_object() {
        pod["nodeSelector"] = spec["nodeSelector"].clone();
    }
    if spec["affinity"]["nodeAffinity"].is_object() {
        pod["affinity"] = json!({"nodeAffinity": spec["affinity"]["nodeAffinity"]});
    }
    if spec["tolerations"].is_array() {
        pod["tolerations"] = spec["tolerations"].clone();
    }
}

/// A move's copy: the claim from and to, who it runs as, and where the
/// app runs.
pub struct Copy<'a> {
    pub namespace: &'a str,
    pub claim: &'a str,
    pub to_claim: &'a str,
    pub run_as: RunAs,
    /// The app's pod spec, whose placement both pods follow.
    pub spec: Option<&'a Value>,
    /// The node the app runs on, where the old volume is attached: the
    /// serving pod goes there too.
    pub node: Option<&'a str>,
}

impl Copy<'_> {
    fn labels(&self, side: &str) -> Value {
        json!({COPY_LABEL: label_value(self.claim), SIDE_LABEL: side})
    }

    /// Labelled [`EXEMPT`](crate::kube::roles::sandbox::EXEMPT) too: they
    /// only talk to each other, so they run on runc where the app's
    /// namespace requires gVisor of the app (#238).
    fn meta(&self, name: &str, side: &str) -> Value {
        let mut labels = self.labels(side);
        labels[crate::kube::roles::sandbox::NAMESPACE_LABEL] =
            json!(crate::kube::roles::sandbox::EXEMPT);
        json!({"name": name, "namespace": self.namespace, "labels": labels})
    }

    fn password_env(&self, name: &str) -> Value {
        json!({"name": name, "valueFrom": {"secretKeyRef": {
            "name": secret_name(self.claim), "key": PASSWORD_KEY}}})
    }

    pub fn secret(&self, password: &str) -> Value {
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": self.meta(&secret_name(self.claim), "secret"),
            "type": "Opaque",
            "stringData": {PASSWORD_KEY: password},
        })
    }

    /// Lets only the pulling pod reach the serving one.
    pub fn network_policy(&self) -> Value {
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": self.meta(&secret_name(self.claim), "policy"),
            "spec": {
                "podSelector": {"matchLabels": self.labels("from")},
                "policyTypes": ["Ingress"],
                "ingress": [{
                    "from": [{"podSelector": {"matchLabels": self.labels("to")}}],
                    "ports": [{"protocol": "TCP", "port": PORT}],
                }],
            },
        })
    }

    /// The pod serving the old volume, read-only, beside the app.
    pub fn source(&self) -> Value {
        let (pod_sc, container_sc) = self.run_as.security();
        let ids = match self.run_as {
            RunAs::Root => "uid = 0\ngid = 0\n",
            RunAs::User(_) => "",
        };
        let script = format!(
            "set -e\n\
             umask 077\n\
             printf 'uz:%s\\n' \"$RSYNC_PASSWORD\" > /tmp/rsyncd.secrets\n\
             cat > /tmp/rsyncd.conf <<EOF\n\
             port = {PORT}\n\
             pid file = /tmp/rsyncd.pid\n\
             use chroot = no\n\
             {ids}\
             [data]\n\
             path = {MOUNT}\n\
             read only = yes\n\
             numeric ids = yes\n\
             auth users = uz\n\
             secrets file = /tmp/rsyncd.secrets\n\
             strict modes = no\n\
             EOF\n\
             exec rsync --daemon --no-detach --config=/tmp/rsyncd.conf --log-file=/dev/stderr\n"
        );
        let mut spec = json!({
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 1,
            "securityContext": pod_sc,
            "containers": [{
                "name": "rsyncd",
                "image": IMAGE,
                "command": ["sh", "-c", script],
                "env": [self.password_env("RSYNC_PASSWORD")],
                "ports": [{"containerPort": PORT}],
                "readinessProbe": {"tcpSocket": {"port": PORT}, "periodSeconds": 2},
                "securityContext": container_sc,
                "volumeMounts": [{"name": "data", "mountPath": MOUNT, "readOnly": true}],
            }],
            // Read-only in the container only: a volume the app has
            // mounted can't be mounted read-only on the node again.
            "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": self.claim}}],
        });
        placement(&mut spec, self.spec);
        if let Some(node) = self.node {
            spec["nodeName"] = json!(node);
        }
        json!({"apiVersion": "v1", "kind": "Pod",
               "metadata": self.meta(&copy_name(self.claim, "from"), "from"), "spec": spec})
    }

    /// The pod on the new claim, in the new place, that pulls the data
    /// ([`rsync_args`] run in it).
    pub fn target(&self) -> Value {
        let (pod_sc, container_sc) = self.run_as.security();
        let mut spec = json!({
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 1,
            "securityContext": pod_sc,
            "containers": [{
                "name": "rsync",
                "image": IMAGE,
                "command": ["sh", "-c", "exec sleep 2147483647"],
                "env": [self.password_env("RSYNC_PASSWORD")],
                "securityContext": container_sc,
                "volumeMounts": [{"name": "data", "mountPath": MOUNT}],
            }],
            "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": self.to_claim}}],
        });
        placement(&mut spec, self.spec);
        json!({"apiVersion": "v1", "kind": "Pod",
               "metadata": self.meta(&copy_name(self.claim, "to"), "to"), "spec": spec})
    }
}

/// The rsync command the pulling pod runs to copy from the serving pod at
/// `ip`: everything, deleting what's gone, keeping owners, modes, times
/// and hard links (owners only as root).
pub fn rsync_args(run_as: RunAs, ip: &str) -> Vec<String> {
    let mut args = vec!["rsync".to_string()];
    match run_as {
        RunAs::Root => args.extend(["-aH", "--numeric-ids"].map(String::from)),
        RunAs::User(_) => args.extend(["-rlptDH"].map(String::from)),
    }
    args.extend(
        [
            "--delete",
            "--exclude=/lost+found",
            "--stats",
            "--human-readable",
        ]
        .map(String::from),
    );
    let host = if ip.contains(':') {
        format!("[{ip}]")
    } else {
        ip.to_string()
    };
    args.push(format!("rsync://uz@{host}:{PORT}/data/"));
    args.push(format!("{MOUNT}/"));
    args
}

/// The last pass's second half, run in the pulling pod with the app
/// stopped: the files changed in the last `minutes` (since the first copy
/// began), compared by content, not by size and time.
pub fn recheck_script(run_as: RunAs, ip: &str, minutes: u64) -> String {
    let args: Vec<String> = rsync_args(run_as, ip)
        .into_iter()
        .filter(|a| a != "--delete")
        .collect();
    let (from, to) = args.split_at(args.len() - 2);
    format!(
        "set -e\ncd {MOUNT}\nfind . -xdev -type f -mmin -{minutes} -print0 > /tmp/recent\n\
         {} --checksum --from0 --files-from=/tmp/recent {} {}\n",
        from.join(" "),
        to[0],
        to[1]
    )
}

/// The lines of rsync's `--stats` worth showing: what was sent.
pub fn stats(out: &str) -> String {
    let pick = |prefix: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(prefix))
            .map(|v| v.trim().to_string())
    };
    let files = pick("Number of regular files transferred:");
    let bytes = pick("Total transferred file size:");
    match (files, bytes) {
        (Some(f), Some(b)) => format!("{f} files, {b}"),
        _ => "done".into(),
    }
}

/// `90` as `1m30s`.
pub fn seconds(s: u64) -> String {
    match s {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m{:02}s", s / 60, s % 60),
        s => format!("{}h{:02}m", s / 3600, (s % 3600) / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hcloud_pv(location: &str) -> Value {
        json!({"spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
            {"key": "csi.hetzner.cloud/location", "operator": "In", "values": [location]}]}]}}}})
    }

    fn class(name: &str, provisioner: &str, places: &[&str]) -> Value {
        json!({"metadata": {"name": name}, "provisioner": provisioner,
               "allowedTopologies": [{"matchLabelExpressions": [
                   {"key": "csi.hetzner.cloud/location", "values": places}]}]})
    }

    #[test]
    fn a_volume_says_its_place() {
        assert_eq!(
            place_of(&hcloud_pv("nbg1")),
            Some(("csi.hetzner.cloud/location".into(), "nbg1".into()))
        );
        let pinned = json!({"spec": {"local": {"path": "/x"}, "nodeAffinity": {"required": {
            "nodeSelectorTerms": [{"matchExpressions": [
                {"key": HOST_LABEL, "operator": "In", "values": ["cp-1"]}]}]}}}});
        assert_eq!(place_of(&pinned), None);
        assert!(local(&pinned));
        assert!(!local(&hcloud_pv("nbg1")));
    }

    #[test]
    fn the_class_of_a_location_is_the_one_naming_it() {
        let classes = [
            class("hcloud-volumes", "csi.hetzner.cloud", &["nbg1"]),
            class("hcloud-volumes-fsn1", "csi.hetzner.cloud", &["fsn1"]),
            class("upcloud", "storage.csi.upcloud.com", &["de-fra1"]),
        ];
        let pick =
            |l| class_for(&classes, l, "csi.hetzner.cloud").map(|c| c["metadata"]["name"].clone());
        assert_eq!(pick("fsn1"), Some(json!("hcloud-volumes-fsn1")));
        assert_eq!(pick("nbg1"), Some(json!("hcloud-volumes")));
        // Another provider's location: its own class.
        assert_eq!(pick("de-fra1"), Some(json!("upcloud")));
        assert_eq!(pick("hel1"), None);
        assert_eq!(known_places(&classes), ["de-fra1", "fsn1", "nbg1"]);
    }

    fn deployment(name: &str, claim: &str, replicas: i64) -> Value {
        json!({"metadata": {"name": name}, "spec": {"replicas": replicas, "template": {"spec": {
            "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": claim}}]}}}})
    }

    fn pod(name: &str, claim: &str, owner: (&str, &str)) -> Value {
        json!({"metadata": {"name": name, "ownerReferences": [
                {"kind": owner.0, "name": owner.1, "controller": true}]},
               "spec": {"volumes": [{"name": "d", "persistentVolumeClaim": {"claimName": claim}}]},
               "status": {"phase": "Running"}})
    }

    fn rs(name: &str, deployment: &str) -> Value {
        json!({"metadata": {"name": name, "ownerReferences": [
            {"kind": "Deployment", "name": deployment, "controller": true}]}})
    }

    #[test]
    fn the_one_writer_is_found_through_its_replicaset() {
        let d = [
            deployment("forgejo", "forgejo-data", 1),
            deployment("other", "x", 1),
        ];
        let r = [rs("forgejo-6dc7", "forgejo")];
        let p = [pod(
            "forgejo-6dc7-kk5pw",
            "forgejo-data",
            ("ReplicaSet", "forgejo-6dc7"),
        )];
        let w = writer("forgejo-data", &d, &[], &r, &p).unwrap().unwrap();
        assert_eq!(w.id(), "deployment/forgejo");
        assert_eq!((w.replicas, w.restore), (1, 1));
        assert!(!w.stopped_by_move());
        assert_eq!(writer("nothing", &d, &[], &r, &p), Ok(None));
    }

    #[test]
    fn more_than_one_writer_is_refused() {
        let two = [deployment("a", "data", 1), deployment("b", "data", 1)];
        let err = writer("data", &two, &[], &[], &[]).unwrap_err();
        assert!(err.contains("more than one writer"), "{err}");
        let wide = [deployment("a", "data", 3)];
        let err = writer("data", &wide, &[], &[], &[]).unwrap_err();
        assert!(err.contains("3 copies"), "{err}");
        // A pod nothing restarts.
        let job = [pod("backup-x", "data", ("Job", "backup"))];
        let err = writer("data", &[deployment("a", "data", 1)], &[], &[], &job).unwrap_err();
        assert!(err.contains("job/backup"), "{err}");
        // A copy pod of a move cut short isn't one.
        let mut copy = pod("move-data-from", "data", ("", ""));
        copy["metadata"]["ownerReferences"] = json!([]);
        copy["metadata"]["labels"] = json!({COPY_LABEL: "data"});
        let one = writer("data", &[deployment("a", "data", 1)], &[], &[], &[copy]);
        assert_eq!(one.unwrap().unwrap().id(), "deployment/a");
    }

    #[test]
    fn a_statefulset_claim_and_a_stopped_app() {
        let sts = json!({"metadata": {"name": "postgres", "annotations": {REPLICAS_ANNOTATION: "1"}},
            "spec": {"replicas": 0, "template": {"spec": {}},
                     "volumeClaimTemplates": [{"metadata": {"name": "data"}}]}});
        let w = writer("data-postgres-0", &[], std::slice::from_ref(&sts), &[], &[])
            .unwrap()
            .unwrap();
        assert_eq!(w.id(), "statefulset/postgres");
        assert!(w.stopped_by_move());
        assert_eq!(w.restore, 1);
        assert_eq!(writer("data-postgres-x", &[], &[sts], &[], &[]), Ok(None));
    }

    #[test]
    fn the_claim_comes_back_as_it_was() {
        let old = json!({"metadata": {"name": "forgejo-data", "namespace": "forgejo", "uid": "u",
            "resourceVersion": "1", "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {"helm.sh/resource-policy": "keep", "meta.helm.sh/release-name": "forgejo",
                            "pv.kubernetes.io/bind-completed": "yes",
                            "volume.kubernetes.io/selected-node": "w-1"}},
            "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "20Gi"}},
                     "storageClassName": "hcloud-volumes", "volumeMode": "Filesystem",
                     "volumeName": "pvc-old"},
            "status": {"phase": "Bound"}});
        let c = claim_again(&old, "pvc-new");
        assert_eq!(c["spec"]["volumeName"], "pvc-new");
        assert_eq!(c["spec"]["storageClassName"], "hcloud-volumes");
        assert_eq!(
            c["metadata"]["annotations"]["meta.helm.sh/release-name"],
            "forgejo"
        );
        assert!(c["metadata"]["annotations"]["pv.kubernetes.io/bind-completed"].is_null());
        assert!(c["metadata"]["annotations"]["volume.kubernetes.io/selected-node"].is_null());
        assert!(c["metadata"]["uid"].is_null());
        assert!(c["status"].is_null());
        assert_eq!(
            c["metadata"]["labels"]["app.kubernetes.io/managed-by"],
            "Helm"
        );
    }

    fn node(labels: Value, taints: Value) -> Value {
        json!({"metadata": {"labels": labels}, "spec": {"taints": taints},
               "status": {"conditions": [{"type": "Ready", "status": "True"}]}})
    }

    #[test]
    fn a_node_takes_the_app_by_its_affinity_and_taints() {
        let spec = json!({"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
            "nodeSelectorTerms": [{"matchExpressions": [
                {"key": "node-role.kubernetes.io/control-plane", "operator": "DoesNotExist"},
                {"key": "provider", "operator": "In", "values": ["hetzner"]}]}]}}}});
        let worker = node(
            json!({"provider": "hetzner", "csi.hetzner.cloud/location": "fsn1"}),
            json!([]),
        );
        assert!(runs_on(&spec, &worker));
        let cp = node(
            json!({"provider": "hetzner", "node-role.kubernetes.io/control-plane": "true"}),
            json!([]),
        );
        assert!(!runs_on(&spec, &cp));
        let tainted = node(
            json!({"provider": "hetzner"}),
            json!([{"key": "uzcode.ai/zone", "value": "ingress", "effect": "NoSchedule"}]),
        );
        assert!(!runs_on(&spec, &tainted));
        let tolerant = json!({"tolerations": [{"key": "uzcode.ai/zone", "operator": "Exists"}]});
        assert!(runs_on(&tolerant, &tainted));
        let fsn1 = class("hcloud-volumes-fsn1", "csi.hetzner.cloud", &["fsn1"]);
        assert!(node_in_class(&worker, &fsn1));
        assert!(!node_in_class(&cp, &fsn1));
    }

    #[test]
    fn the_copy_pods_follow_the_app_and_only_they_talk() {
        let spec = json!({"nodeSelector": {"provider": "hetzner"},
                          "tolerations": [{"key": "x", "operator": "Exists"}]});
        let copy = Copy {
            namespace: "forgejo",
            claim: "forgejo-data",
            to_claim: "forgejo-data-fsn1",
            run_as: RunAs::Root,
            spec: Some(&spec),
            node: Some("workers-je6ayq"),
        };
        let from = copy.source();
        assert_eq!(from["spec"]["nodeName"], "workers-je6ayq");
        assert_eq!(
            from["spec"]["containers"][0]["volumeMounts"][0]["readOnly"],
            true
        );
        assert!(
            from["spec"]["containers"][0]["command"][2]
                .as_str()
                .unwrap()
                .contains("uid = 0")
        );
        let to = copy.target();
        assert_eq!(to["spec"]["nodeSelector"]["provider"], "hetzner");
        assert!(to["spec"]["nodeName"].is_null());
        assert_eq!(
            to["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"],
            "forgejo-data-fsn1"
        );
        let policy = copy.network_policy();
        assert_eq!(
            policy["spec"]["podSelector"]["matchLabels"][SIDE_LABEL],
            "from"
        );
        assert_eq!(
            policy["spec"]["ingress"][0]["from"][0]["podSelector"]["matchLabels"][SIDE_LABEL],
            "to"
        );
        let args = rsync_args(RunAs::Root, "10.42.11.9");
        assert!(args.contains(&"--numeric-ids".to_string()));
        assert_eq!(args[args.len() - 2], "rsync://uz@10.42.11.9:8730/data/");
    }

    #[test]
    fn a_restricted_namespace_copies_as_the_app() {
        let ns =
            json!({"metadata": {"labels": {"pod-security.kubernetes.io/enforce": "restricted"}}});
        let spec = json!({"securityContext": {"runAsUser": 1000}});
        assert_eq!(RunAs::of(&ns, Some(&spec)), Ok(RunAs::User(1000)));
        assert!(RunAs::of(&ns, None).is_err());
        assert_eq!(RunAs::of(&json!({}), None), Ok(RunAs::Root));
        let args = rsync_args(RunAs::User(1000), "10.0.0.1");
        assert!(!args.contains(&"--numeric-ids".to_string()));
        let script = recheck_script(RunAs::Root, "10.0.0.1", 7);
        assert!(script.contains("-mmin -7"), "{script}");
        assert!(
            script.contains(
                "--checksum --from0 --files-from=/tmp/recent rsync://uz@10.0.0.1:8730/data/ /data/"
            ),
            "{script}"
        );
        assert!(!script.contains("--delete"), "{script}");
    }

    #[test]
    fn names_fit() {
        let long = "a".repeat(80);
        assert!(copy_name(&long, "from").len() <= 63);
        assert!(secret_name(&long).len() <= 63);
        assert!(label_value(&long).len() <= 63);
        assert_eq!(seconds(90), "1m30s");
        let out =
            "Number of regular files transferred: 12\nTotal transferred file size: 3.4M bytes\n";
        assert_eq!(stats(out), "12 files, 3.4M bytes");
    }
}
