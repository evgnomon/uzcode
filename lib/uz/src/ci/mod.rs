// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz ci`: Forgejo Actions on your own cluster, one throwaway pod per job,
//! in the `ci` zone (ADR-0001, milestone 3).
//!
//! A controller, `uz ci serve` (this crate's static `uz-ci` in a small
//! image, a Deployment in `ci-system`), asks Forgejo for the jobs waiting
//! in each pool's scope, registers an ephemeral runner for each, and starts
//! a pod in `ci` that runs `forgejo-runner one-job --handle <job>` for
//! exactly that job. Forgejo removes the runner once the job is done, and
//! the controller removes the pod, its token and anything a job left
//! behind.
//!
//! Only the controller holds the Forgejo token (of the `uz-ci` account),
//! and its service account may only make pods and secrets in `ci`. A job
//! pod gets the same treatment as a workspace: no service account token,
//! Pod Security `baseline`, the ci zone's nodes only, and a default-deny
//! NetworkPolicy that lets it out to DNS, the internet and the edge, and
//! to nothing of the cluster.
//!
//! Once every node a job may land on has gVisor (`uzcoded` labels it
//! `uzcode.ai/gvisor`), the job pods run on the `gvisor` RuntimeClass
//! (#235): the job talks to gVisor's kernel, network stack and all, not
//! the node's, so a kernel bug is not enough to get out of it. Until then
//! they run on runc in a user namespace of their own (`hostUsers: false`),
//! and the controller says which nodes it waits for ([`kernel`]). On
//! gVisor the pod has no user namespace (runsc can't join one yet,
//! google/gvisor#13303): root in a job is root of gVisor's kernel. The
//! runtime has directfs off (#242), so past an exploit of gVisor's kernel
//! a job is nobody on the node, without capabilities. It costs uzcode's
//! Build about an eighth over runc (#243), the most in the tests (+18%)
//! and the packing (+16%), where it runs the most processes and file
//! work through gVisor's kernel. The compile cache is no
//! slower through gVisor's network stack (0.11-0.13 s a hit, as on runc).
//!
//! A job that comes from a pull request from a fork never gets a pod: the
//! controller takes it itself and ends it, saying why in its log
//! ([`origin`]; ADR-0001, Amendment 6). So does one whose origin can't be
//! told. Someone who may write to the repository reads the change and
//! pushes it to a branch there, and its jobs run then.
//!
//! A job runs in the pod itself (the runner's `host` mode), in the image
//! its pool gives its `runs-on` label: the runner binary is copied in from
//! the controller's image first, so any image with a shell will do.
//!
//! The pools live in the user config first,
//! `~/.config/uzcode/kube/<context>/ci.yaml`; `uz ci apply` delivers them
//! to the `ci-pools` ConfigMap the controller reads each round, and
//! `uz ci save` takes in what the cluster has.

pub mod forgejo;
pub mod kubeapi;
pub mod origin;
pub mod serve;

use crate::kube::cluster::{Node, ZONE_LABEL, ZONE_TAINT_KEY};
use crate::kube::roles::sandbox;
use crate::kube::{restricted_container, restricted_pod};
use anyhow::{Context, Result, bail};
use origin::Origin;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

/// Where the jobs run.
pub const NAMESPACE: &str = "ci";
/// Where the controller runs, with the Forgejo token.
pub const SYSTEM_NAMESPACE: &str = "ci-system";
/// The zone (ADR-0001) the jobs run in once the cluster has one.
pub const ZONE: &str = "ci";
/// The jobs' NetworkPolicy.
pub const POLICY: &str = "ci-jobs";
/// The controller's Deployment, service account, Role and its binding.
pub const CONTROLLER: &str = "uz-ci";
/// The Forgejo account the controller acts as.
pub const BOT: &str = "uz-ci";
/// The secret in [`SYSTEM_NAMESPACE`] with the bot's token, key `token`.
pub const TOKEN_SECRET: &str = "forgejo-token";
/// The ConfigMap in [`SYSTEM_NAMESPACE`] with the pools, key `pools.json`.
pub const POOLS_CONFIG: &str = "ci-pools";
/// The login to the cluster's registry, in both namespaces.
pub const PULL_SECRET: &str = "registry";
/// The image the controller and the job pods' runner come from, on
/// `registry_host`.
pub const IMAGE_NAME: &str = "uzcode-ci";
/// The uid the controller runs as.
pub const UID: u32 = 65532;

/// What every object the controller makes carries.
pub const MANAGED_BY: &str = "app.kubernetes.io/managed-by";
/// The pool a job pod is from.
pub const POOL_LABEL: &str = "uzcode.ai/ci-pool";
/// The Forgejo job a pod runs, by id.
pub const JOB_LABEL: &str = "uzcode.ai/ci-job";
/// The job attempt's handle.
pub const HANDLE: &str = "uzcode.ai/ci-handle";
/// The id of the ephemeral runner registered for the pod.
pub const RUNNER: &str = "uzcode.ai/ci-runner";
/// When the controller started the pod, in seconds since the epoch.
pub const STARTED: &str = "uzcode.ai/ci-started";

/// Where the runner binary is in the controller's image.
pub const RUNNER_BINARY: &str = "/forgejo-runner";
/// The CA bundle in the controller's image, which the runner trusts in a
/// job pod too: a job's image may have none.
pub const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
/// Where a job pod has the runner, copied there by its init container.
const RUNNER_DIR: &str = "/uz-ci-runner";
/// Where a job pod has its runner's token, and the runner's config
/// ([`runner_config`]).
const TOKEN_DIR: &str = "/etc/uz-ci";
/// How often a runner tells Forgejo how its job goes and sends the log's new
/// lines, so a live log is this far behind. The runner's own default is every
/// second, two requests each time: a few jobs at once made a fifth of
/// Forgejo's work (#305).
const REPORT_INTERVAL: &str = "5s";
/// How long a job may take unless its pool says otherwise.
pub const DEFAULT_TIMEOUT: &str = "3h";
/// The prefix of every runner the controller registers.
pub const RUNNER_PREFIX: &str = "uz-ci-";
/// The RustFS bucket the pools' compile caches are in, each under a prefix
/// of the pool's name.
pub const CACHE_BUCKET: &str = "ci-cache";
/// How long a compile cache entry stays in the bucket after it's written.
/// sccache never deletes, and a hit doesn't renew an entry, so a rebuild
/// writes the entries still in use again after this.
pub const CACHE_DAYS: u32 = 14;

/// A pool of runners: who it serves, with what, and how many at once.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pool {
    /// An organization (`uzcode`) or a repository (`uzcode/uzcode`):
    /// whose jobs the pool runs.
    pub scope: String,
    /// The `runs-on` labels the pool answers to, each with the image its
    /// jobs run in.
    pub labels: BTreeMap<String, String>,
    /// How many jobs run at the same time.
    pub max: u32,
    /// CPUs each job reserves, e.g. 2 or 500m.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<String>,
    /// Memory each job reserves and may use, e.g. 4Gi.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    /// How long a job may take, e.g. 90m or 3h.
    #[serde(default = "default_timeout")]
    pub timeout: String,
    /// Whether the pool's jobs share a compile cache: sccache's settings
    /// and a key to the pool's own prefix of the [`CACHE_BUCKET`] bucket on
    /// the cluster's RustFS, in their environment (see [`cache_secret`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cache: bool,
}

fn default_timeout() -> String {
    DEFAULT_TIMEOUT.into()
}

/// The pools by name.
pub type Pools = BTreeMap<String, Pool>;

/// A pool name has to fit in a pod name with a job's id after it.
pub fn check_pool_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 30
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if !ok {
        bail!("'{name}' can't be a pool name: use up to 30 lowercase letters, digits and dashes");
    }
    Ok(())
}

/// The API path of a scope: `/orgs/ORG` or `/repos/OWNER/REPO`.
pub fn scope_path(scope: &str) -> Result<String> {
    let part = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    match scope.split('/').collect::<Vec<_>>()[..] {
        [org] if part(org) => Ok(format!("/orgs/{org}")),
        [owner, repo] if part(owner) && part(repo) => Ok(format!("/repos/{owner}/{repo}")),
        _ => bail!("--scope {scope:?}: want an organization (ORG) or a repository (OWNER/REPO)"),
    }
}

/// `90m`, `3h`, `45s` or plain seconds, as seconds.
pub fn parse_duration(text: &str) -> Result<u64> {
    let text = text.trim();
    let (digits, unit) = text.split_at(
        text.find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len()),
    );
    let n: u64 = digits
        .parse()
        .with_context(|| format!("{text:?} is not a duration like 90m or 3h"))?;
    let scale = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => bail!("{text:?} is not a duration like 90m or 3h"),
    };
    Ok(n * scale)
}

/// A `--label NAME=IMAGE`.
pub fn parse_label(text: &str) -> Result<(String, String)> {
    let (name, image) = text
        .split_once('=')
        .with_context(|| format!("--label {text:?}: want NAME=IMAGE, e.g. debian=debian:trixie"))?;
    let name = name.trim();
    let ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    if !ok || image.trim().is_empty() {
        bail!("--label {text:?}: want NAME=IMAGE, e.g. debian=debian:trixie");
    }
    Ok((name.to_string(), image.trim().to_string()))
}

/// Whether `pool` makes sense: a scope, labels and a timeout uz can read.
pub fn check_pool(name: &str, pool: &Pool) -> Result<()> {
    check_pool_name(name)?;
    scope_path(&pool.scope)?;
    if pool.labels.is_empty() {
        bail!("pool {name} has no labels: give it one with --label NAME=IMAGE");
    }
    if pool.max == 0 {
        bail!("pool {name}: --max has to be at least 1");
    }
    parse_duration(&pool.timeout)?;
    Ok(())
}

/// The name of a pool's cache: its RustFS user and policy, and the secret
/// in `ci` its jobs take their environment from.
pub fn cache_name(pool: &str) -> String {
    format!("{CACHE_BUCKET}-{pool}")
}

/// What a pool's cache user may do: read, write and list its own prefix of
/// [`CACHE_BUCKET`], so one pool's jobs can't plant objects another pool's
/// build picks up.
pub fn cache_policy(pool: &str) -> Value {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
            "Resource": [format!("arn:aws:s3:::{CACHE_BUCKET}/{pool}/*")],
        }, {
            "Effect": "Allow",
            "Action": ["s3:ListBucket"],
            "Resource": [format!("arn:aws:s3:::{CACHE_BUCKET}")],
            "Condition": {"StringLike": {"s3:prefix": [format!("{pool}/*")]}},
        }],
    })
}

/// The secret a pool's jobs take their environment from: sccache's S3
/// settings for the pool's prefix of [`CACHE_BUCKET`] at `host` (RustFS,
/// as the edge serves it), and the pool's key. `scripts/ci_dist_setup.sh`
/// turns sccache on when it finds them.
pub fn cache_secret(pool: &str, host: &str, secret_key: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        // No managed-by: the controller sweeps its own secrets.
        "metadata": {"name": cache_name(pool), "namespace": NAMESPACE, "labels": {
            "app.kubernetes.io/name": "ci-cache",
            POOL_LABEL: pool,
        }},
        "stringData": {
            "SCCACHE_BUCKET": CACHE_BUCKET,
            "SCCACHE_ENDPOINT": host,
            "SCCACHE_S3_USE_SSL": "true",
            "SCCACHE_REGION": "us-east-1",
            "SCCACHE_S3_KEY_PREFIX": pool,
            "AWS_ACCESS_KEY_ID": cache_name(pool),
            "AWS_SECRET_ACCESS_KEY": secret_key,
        },
    })
}

/// The pools' file in the user config for `context`.
pub fn pools_path(home: &Path, context: &str) -> PathBuf {
    home.join(".config/uzcode/kube")
        .join(context.replace('/', "_"))
        .join("ci.yaml")
}

#[derive(Default, Serialize, Deserialize)]
struct PoolsFile {
    #[serde(default)]
    pools: Pools,
}

/// The pools in `path`, none when it isn't there.
pub fn read_pools(path: &Path) -> Result<Pools> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Pools::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let file: PoolsFile =
        serde_yaml::from_str(&text).with_context(|| format!("reading {}", path.display()))?;
    for (name, pool) in &file.pools {
        check_pool(name, pool).with_context(|| format!("in {}", path.display()))?;
    }
    Ok(file.pools)
}

/// Writes `pools` to `path`.
pub fn write_pools(path: &Path, pools: &Pools) -> Result<()> {
    let body = serde_yaml::to_string(&PoolsFile {
        pools: pools.clone(),
    })?;
    let text = format!(
        "# The CI runner pools of this cluster: `uz ci up` and `uz ci save` write\n\
         # this file, `uz ci apply` delivers it to the cluster.\n{body}"
    );
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("making {}", dir.display()))?;
    }
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))
}

/// The pools in the [`POOLS_CONFIG`] ConfigMap, as `kubectl get -o json`
/// gives it.
pub fn pools_from_config(config: &Value) -> Result<Pools> {
    match config["data"]["pools.json"].as_str() {
        Some(text) => serde_json::from_str(text).context("reading the pools in ci-system/ci-pools"),
        None => Ok(Pools::new()),
    }
}

/// The ConfigMap the controller reads the pools from.
pub fn pools_config(pools: &Pools) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": POOLS_CONFIG, "namespace": SYSTEM_NAMESPACE, "labels": {MANAGED_BY: CONTROLLER}},
        "data": {"pools.json": serde_json::to_string_pretty(pools).unwrap_or_default()},
    })
}

/// The jobs' namespace, labelled with its zone so its pods may tolerate
/// the zone's taint, under Pod Security `baseline`, and, while the jobs
/// run on gVisor (`kernel`), required to ([`sandbox::label`]); and the
/// controller's, under `restricted`.
pub fn namespaces(kernel: &Kernel) -> Vec<Value> {
    vec![
        sandbox::label(
            json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": NAMESPACE, "labels": {
                    ZONE_TAINT_KEY: ZONE,
                    "pod-security.kubernetes.io/enforce": "baseline",
                    "pod-security.kubernetes.io/enforce-version": "latest",
                }},
            }),
            kernel.runtime_class.as_deref(),
        ),
        json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": SYSTEM_NAMESPACE, "labels": {
                "pod-security.kubernetes.io/enforce": "restricted",
                "pod-security.kubernetes.io/enforce-version": "latest",
            }},
        }),
    ]
}

/// Both namespaces' default ServiceAccount, mounting no token: the jobs
/// run on it, and the controller has an account of its own.
pub fn default_accounts() -> Vec<Value> {
    [NAMESPACE, SYSTEM_NAMESPACE]
        .map(crate::kube::roles::tokens::no_token_account)
        .to_vec()
}

/// The jobs' NetworkPolicy: the workspaces' one, see
/// [`crate::workspace::network_policy`].
pub fn job_policy(nodes: &[Node], edge_ports: &[u16]) -> Value {
    crate::workspace::untrusted_policy(NAMESPACE, POLICY, nodes, edge_ports)
}

/// The controller's NetworkPolicy: nothing comes in; it goes out to the
/// API server and to Forgejo on the edge.
pub fn system_policy() -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": CONTROLLER, "namespace": SYSTEM_NAMESPACE},
        "spec": {
            "podSelector": {},
            "policyTypes": ["Ingress"],
        },
    })
}

/// The controller's service account, and what it may do: make, read and
/// remove pods and secrets in `ci`, read its pools, and nothing else.
pub fn rbac() -> Vec<Value> {
    let binding = |namespace: &str| {
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": CONTROLLER, "namespace": namespace},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": CONTROLLER},
            "subjects": [{"kind": "ServiceAccount", "name": CONTROLLER, "namespace": SYSTEM_NAMESPACE}],
        })
    };
    vec![
        json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": CONTROLLER, "namespace": SYSTEM_NAMESPACE},
        }),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": CONTROLLER, "namespace": NAMESPACE},
            "rules": [{
                "apiGroups": [""],
                "resources": ["pods", "secrets"],
                "verbs": ["create", "delete", "get", "list"],
            }, {
                // What a failed runner said, for the controller's log.
                "apiGroups": [""],
                "resources": ["pods/log"],
                "verbs": ["get"],
            }],
        }),
        binding(NAMESPACE),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": CONTROLLER, "namespace": SYSTEM_NAMESPACE},
            "rules": [{
                "apiGroups": [""],
                "resources": ["configmaps"],
                "resourceNames": [POOLS_CONFIG],
                "verbs": ["get"],
            }],
        }),
        binding(SYSTEM_NAMESPACE),
    ]
}

/// What the controller needs to know about the cluster.
#[derive(Debug, Clone, PartialEq)]
pub struct Setup {
    /// The controller's image, which the job pods take the runner from.
    pub image: String,
    /// Forgejo, as the jobs reach it: `https://git.example.com`.
    pub forgejo_url: String,
    /// Whether the pods pull with [`PULL_SECRET`].
    pub pull_secret: bool,
    /// Whether the cluster has a ci [`ZONE`]: then the jobs run there and
    /// nowhere else.
    pub zoned: bool,
    /// The kernel the jobs run on, [`kernel`].
    pub kernel: Kernel,
}

/// The kernel the jobs run on: gVisor's ([`sandbox::CLASS`]) once every
/// node a job may land on has it, else the node's (runc), with the nodes
/// it waits for.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Kernel {
    /// The RuntimeClass of the job pods; none is runc.
    pub runtime_class: Option<String>,
    /// The nodes jobs may run on whose containerd has no gVisor yet (no
    /// [`sandbox::LABEL`]); empty with a RuntimeClass.
    pub without_gvisor: Vec<String>,
}

impl Kernel {
    /// What the controller says about it when it starts.
    pub fn describe(&self) -> String {
        match (&self.runtime_class, self.without_gvisor.is_empty()) {
            (Some(class), _) => format!("on gVisor's kernel (RuntimeClass {class})"),
            (None, true) => "on the node's kernel (runc): no node to run them on yet".into(),
            (None, false) => format!(
                "on the node's kernel (runc): not every node they may run on has gVisor \
                 ({}=true, set by uzcoded); not yet: {}",
                sandbox::LABEL,
                self.without_gvisor.join(", ")
            ),
        }
    }
}

/// The nodes a job may run on: the ci zone's when the cluster has one,
/// else any node that is neither a controller nor kept by a zone.
pub fn job_nodes(nodes: &[Node]) -> Vec<&Node> {
    let zone: Vec<&Node> = nodes
        .iter()
        .filter(|n| n.label(ZONE_LABEL) == Some(ZONE))
        .collect();
    if !zone.is_empty() {
        return zone;
    }
    nodes
        .iter()
        .filter(|n| !n.control_plane && n.taints.iter().all(|t| t.key != ZONE_TAINT_KEY))
        .collect()
}

/// The kernel for the jobs on `nodes`: gVisor's network stack and all
/// ([`sandbox::CLASS`]) once every node a job may land on has it. Nothing
/// reaches a job pod over the network (not even a port-forward), so it
/// needs neither the host's sockets nor the workspaces' setuid.
pub fn kernel(nodes: &[Node]) -> Kernel {
    let hosts = job_nodes(nodes);
    let without_gvisor: Vec<String> = hosts
        .iter()
        .filter(|n| n.label(sandbox::LABEL) != Some("true"))
        .map(|n| n.name.clone())
        .collect();
    let ready = !hosts.is_empty() && without_gvisor.is_empty();
    Kernel {
        runtime_class: ready.then(|| sandbox::CLASS.to_string()),
        without_gvisor,
    }
}

/// The controller's environment that says which kernel the jobs get:
/// `uz ci enable` sets it, and `uz kube sync` keeps it up to date with
/// the nodes (`kube::roles::ci`).
pub fn kernel_env(kernel: &Kernel) -> [(&'static str, String); 2] {
    [
        (
            "UZ_CI_RUNTIME_CLASS",
            kernel.runtime_class.clone().unwrap_or_default(),
        ),
        ("UZ_CI_WITHOUT_GVISOR", kernel.without_gvisor.join(",")),
    ]
}

/// The kernel in the controller's environment, as [`kernel_env`] put it.
pub fn kernel_from_env(var: impl Fn(&str) -> Option<String>) -> Kernel {
    let class = var("UZ_CI_RUNTIME_CLASS").unwrap_or_default();
    Kernel {
        runtime_class: (!class.is_empty()).then_some(class),
        without_gvisor: var("UZ_CI_WITHOUT_GVISOR")
            .unwrap_or_default()
            .split(',')
            .filter(|n| !n.is_empty())
            .map(String::from)
            .collect(),
    }
}

/// The controller's Deployment: one replica, on a node of no zone, under
/// Pod Security `restricted`.
pub fn controller(setup: &Setup) -> Value {
    let mut pod = json!({
        "serviceAccountName": CONTROLLER,
        "enableServiceLinks": false,
        "securityContext": restricted_pod(UID),
        // On the trusted nodes: not on the control plane, and not in any
        // zone, which taints its nodes.
        "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
            "nodeSelectorTerms": [{"matchExpressions": [
                {"key": "node-role.kubernetes.io/control-plane", "operator": "DoesNotExist"},
            ]}],
        }}},
        "containers": [{
            "name": "controller",
            "image": setup.image,
            "imagePullPolicy": "Always",
            "args": ["serve"],
            "env": [
                {"name": "UZ_CI_FORGEJO_URL", "value": setup.forgejo_url},
                {"name": "UZ_CI_RUNNER_IMAGE", "value": setup.image},
                {"name": "UZ_CI_PULL_SECRET", "value": if setup.pull_secret { PULL_SECRET } else { "" }},
                {"name": "UZ_CI_ZONED", "value": if setup.zoned { "1" } else { "0" }},
                {"name": "UZ_CI_TOKEN", "valueFrom": {"secretKeyRef": {"name": TOKEN_SECRET, "key": "token"}}},
            ],
            "securityContext": {
                "readOnlyRootFilesystem": true,
                "allowPrivilegeEscalation": false,
                "capabilities": {"drop": ["ALL"]},
            },
            "resources": {
                "requests": {"cpu": "10m", "memory": "32Mi"},
                "limits": {"memory": "128Mi"},
            },
        }],
    });
    pod["containers"][0]["securityContext"]
        .as_object_mut()
        .expect("an object")
        .extend(
            restricted_container()
                .as_object()
                .cloned()
                .unwrap_or_default(),
        );
    let env = pod["containers"][0]["env"].as_array_mut().expect("a list");
    for (name, value) in kernel_env(&setup.kernel) {
        env.push(json!({"name": name, "value": value}));
    }
    if setup.pull_secret {
        pod["imagePullSecrets"] = json!([{"name": PULL_SECRET}]);
    }
    json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": CONTROLLER, "namespace": SYSTEM_NAMESPACE, "labels": {"app.kubernetes.io/name": CONTROLLER}},
        "spec": {
            "replicas": 1,
            // Never two controllers starting pods for the same jobs.
            "strategy": {"type": "Recreate"},
            "selector": {"matchLabels": {"app.kubernetes.io/name": CONTROLLER}},
            "template": {
                "metadata": {"labels": {"app.kubernetes.io/name": CONTROLLER}},
                "spec": pod,
            },
        },
    })
}

/// A job Forgejo has for a runner, from `GET .../actions/runners/jobs`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Job {
    pub id: i64,
    #[serde(default)]
    pub attempt: i64,
    #[serde(default)]
    pub handle: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub runs_on: Option<Vec<String>>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub repo_id: i64,
    /// The run it's a job of, from Forgejo 16 on.
    #[serde(default)]
    pub run_id: Option<i64>,
}

impl Job {
    /// The run it says it's a job of, if it says so.
    fn run(&self) -> Option<i64> {
        self.run_id.filter(|id| *id > 0)
    }

    fn runs_on(&self) -> &[String] {
        self.runs_on.as_deref().unwrap_or_default()
    }
}

/// An ephemeral runner, as Forgejo registered it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Runner {
    pub id: i64,
    pub uuid: String,
    pub token: String,
}

/// The pod a job runs in, and the secret with its runner's token.
pub fn pod_name(pool: &str, job: &Job) -> String {
    let mut name = format!("ci-{pool}-{}-{}", job.id, job.attempt);
    name.truncate(63);
    name
}

/// The image `job` runs in: its first `runs-on` label the pool has, else
/// the pool's first.
pub fn image_for<'a>(pool: &'a Pool, job: &Job) -> &'a str {
    job.runs_on()
        .iter()
        .find_map(|l| pool.labels.get(l))
        .or_else(|| pool.labels.values().next())
        .map(String::as_str)
        .unwrap_or_default()
}

/// The name an ephemeral runner gets: the pool and the job, so `uz ci down`
/// and the controller find their own.
pub fn runner_name(pool: &str, job: &Job) -> String {
    format!("{RUNNER_PREFIX}{pool}-{}-{}", job.id, job.attempt)
}

/// Whether a runner named `name` is one of `pool`'s.
pub fn is_pools_runner(pool: &str, name: &str) -> bool {
    name.strip_prefix(RUNNER_PREFIX)
        .and_then(|rest| rest.strip_prefix(pool))
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|rest| rest.split('-').all(|n| n.parse::<u64>().is_ok()))
}

/// The runner's config file: what `one-job` has no flag for.
fn runner_config() -> String {
    format!("runner:\n  report_interval: {REPORT_INTERVAL}\n")
}

/// The secret with a job's runner token and config, and the pod that runs
/// the job.
pub fn job_objects(
    setup: &Setup,
    pool_name: &str,
    pool: &Pool,
    job: &Job,
    runner: &Runner,
    now: u64,
) -> (Value, Value) {
    let name = pod_name(pool_name, job);
    let labels = json!({
        MANAGED_BY: CONTROLLER,
        "app.kubernetes.io/name": "ci-job",
        POOL_LABEL: pool_name,
        JOB_LABEL: job.id.to_string(),
    });
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": name, "namespace": NAMESPACE, "labels": labels},
        "stringData": {"token": runner.token, "config.yaml": runner_config()},
    });
    let mut args = vec![
        "one-job".to_string(),
        "--config".into(),
        format!("{TOKEN_DIR}/config.yaml"),
        "--url".into(),
        setup.forgejo_url.clone(),
        "--uuid".into(),
        runner.uuid.clone(),
        "--token-url".into(),
        format!("file:{TOKEN_DIR}/token"),
    ];
    for label in pool.labels.keys() {
        args.extend(["--label".into(), format!("{label}:host")]);
    }
    args.extend(["--handle".into(), job.handle.clone(), "--wait".into()]);

    let mut requests = serde_json::Map::new();
    let mut limits = serde_json::Map::new();
    if let Some(cpu) = &pool.cpu {
        requests.insert("cpu".into(), json!(cpu));
    }
    if let Some(memory) = &pool.memory {
        requests.insert("memory".into(), json!(memory));
        limits.insert("memory".into(), json!(memory));
    }
    let image = image_for(pool, job);
    let mut spec = json!({
        "restartPolicy": "Never",
        "activeDeadlineSeconds": parse_duration(&pool.timeout).unwrap_or(3 * 3600),
        "terminationGracePeriodSeconds": 10,
        // On runc, root in a job is an unprivileged uid on the node. On
        // gVisor it is root of gVisor's kernel, and the pod can't have a
        // user namespace: runsc can't join the one containerd makes for it
        // (the gofer's setns gets EINVAL, google/gvisor#13303), so it would
        // never start.
        "hostUsers": setup.kernel.runtime_class.is_some(),
        // Nothing in a job talks to the API as the job.
        "automountServiceAccountToken": false,
        "enableServiceLinks": false,
        "initContainers": [{
            "name": "runner",
            "image": setup.image,
            // The controller's own image, which moves with it.
            "imagePullPolicy": "Always",
            "args": ["copy-runner", RUNNER_DIR],
            "volumeMounts": [{"name": "runner", "mountPath": RUNNER_DIR}],
        }],
        "containers": [{
            "name": "job",
            "image": image,
            "imagePullPolicy": if image.ends_with(":latest") { "Always" } else { "IfNotPresent" },
            "command": [format!("{RUNNER_DIR}/forgejo-runner")],
            "args": args,
            // The job works in the container's own filesystem, not on an
            // emptyDir: on gVisor the rootfs writes go to the sandbox's
            // overlay, in memory backed by a file, while an emptyDir is a
            // host directory the gofer opens for gVisor's kernel (directfs
            // is off, #242). uzcode's Build by hand on core's ci node
            // (#243): 955 s on the rootfs against 1126 s on an emptyDir,
            // and 843 s on runc.
            "workingDir": "/root",
            "env": [
                {"name": "HOME", "value": "/root"},
                {"name": "SSL_CERT_FILE", "value": format!("{RUNNER_DIR}/ca-certificates.crt")},
            ],
            "resources": {"requests": requests, "limits": limits},
            "volumeMounts": [
                {"name": "runner", "mountPath": RUNNER_DIR, "readOnly": true},
                {"name": "token", "mountPath": TOKEN_DIR, "readOnly": true},
            ],
        }],
        "volumes": [
            {"name": "runner", "emptyDir": {}},
            {"name": "token", "secret": {"secretName": name, "defaultMode": 0o400}},
        ],
    });
    if setup.pull_secret {
        spec["imagePullSecrets"] = json!([{"name": PULL_SECRET}]);
    }
    if pool.cache {
        // Optional: a pool whose cache isn't made yet still runs, uncached.
        spec["containers"][0]["envFrom"] =
            json!([{"secretRef": {"name": cache_name(pool_name), "optional": true}}]);
    }
    sandbox::put_on(&mut spec, setup.kernel.runtime_class.as_deref());
    if setup.zoned {
        spec["nodeSelector"] = json!({ZONE_LABEL: ZONE});
        spec["tolerations"] = json!([{
            "key": ZONE_TAINT_KEY, "operator": "Equal", "value": ZONE, "effect": "NoExecute",
        }]);
    }
    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": NAMESPACE,
            "labels": labels,
            "annotations": {
                HANDLE: job.handle,
                RUNNER: runner.id.to_string(),
                STARTED: now.to_string(),
                "uzcode.ai/ci-job-name": job.name,
            },
        },
        "spec": spec,
    });
    (secret, pod)
}

/// What the controller knows of a job pod.
#[derive(Debug, Clone, PartialEq)]
pub struct PodState {
    pub name: String,
    pub pool: String,
    pub job: String,
    pub handle: String,
    pub runner: Option<i64>,
    pub phase: String,
    pub started: u64,
}

impl PodState {
    pub fn done(&self) -> bool {
        self.phase == "Succeeded" || self.phase == "Failed"
    }
}

/// The job pods in a `pods` list.
pub fn pod_states(list: &Value) -> Vec<PodState> {
    list["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let meta = &p["metadata"];
            let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
            Some(PodState {
                name: meta["name"].as_str()?.to_string(),
                pool: meta["labels"][POOL_LABEL].as_str()?.to_string(),
                job: text(&meta["labels"][JOB_LABEL]),
                handle: text(&meta["annotations"][HANDLE]),
                runner: meta["annotations"][RUNNER]
                    .as_str()
                    .and_then(|r| r.parse().ok()),
                phase: text(&p["status"]["phase"]),
                started: meta["annotations"][STARTED]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
            })
        })
        .collect()
}

/// What a refused job's log says.
pub fn refusal_log(why: &str) -> Vec<String> {
    vec![
        format!("uz ci doesn't run this job: {why}."),
        "Only a commit pushed by someone who may write to the repository gets a pod on this \
         cluster, whatever the settings or an approval here say (uzcode's ADR-0001, Amendment 6)."
            .into(),
        "Someone who may can read the change and push it to a branch of the repository: its \
         jobs run then."
            .into(),
    ]
}

/// Something the controller does about a pool.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Register a runner for the job and start its pod.
    Start(Job),
    /// End the job without a pod, saying why in its log.
    Refuse { job: Job, why: String },
    /// Remove a pod, its token and its runner.
    Remove {
        pod: String,
        runner: Option<i64>,
        why: String,
        /// The job's handle, when its runner failed before the job ended:
        /// it is tried again, after a while.
        failed: Option<String>,
    },
}

/// How long a pod may run without its job on Forgejo's list before it is
/// taken for one whose job was cancelled or went to another runner.
pub const ORPHAN_GRACE: u64 = 180;
/// How long past its timeout a pod may hang on, e.g. waiting for a node.
pub const STUCK_GRACE: u64 = 600;

/// The `jobs` that wait for a pod of `pool` and have none yet.
pub fn waiting<'a>(name: &str, pool: &Pool, jobs: &'a [Job], pods: &[PodState]) -> Vec<&'a Job> {
    let have: BTreeSet<&str> = pods
        .iter()
        .filter(|p| p.pool == name)
        .map(|p| p.handle.as_str())
        .collect();
    jobs.iter()
        .filter(|j| j.status == "waiting" && !j.handle.is_empty())
        .filter(|j| !have.contains(j.handle.as_str()))
        .filter(|j| j.runs_on().iter().all(|l| pool.labels.contains_key(l)))
        .collect()
}

/// What to do about `pool` with the `jobs` Forgejo has for it and the
/// pods there are of it, at `now`: remove the pods that are done, stuck or
/// whose job is gone, and start one for each waiting job, up to `max`.
///
/// Only a job that `origins` (by its handle) says is the repository's own
/// gets a pod. One from a fork, or that can't be told, is refused, however
/// many run. One that isn't in `origins` yet waits.
pub fn reconcile(
    name: &str,
    pool: &Pool,
    jobs: &[Job],
    pods: &[PodState],
    origins: &HashMap<String, Origin>,
    now: u64,
) -> Vec<Action> {
    let timeout = parse_duration(&pool.timeout).unwrap_or(3 * 3600);
    let listed: BTreeSet<&str> = jobs.iter().map(|j| j.handle.as_str()).collect();
    let mut actions = Vec::new();
    let mut live = 0;
    for pod in pods.iter().filter(|p| p.pool == name) {
        let age = now.saturating_sub(pod.started);
        let why = if pod.done() {
            Some(format!("its job is done ({})", pod.phase.to_lowercase()))
        } else if age > timeout + STUCK_GRACE {
            Some(format!("it ran past the pool's {} timeout", pool.timeout))
        } else if age > ORPHAN_GRACE && !listed.contains(pod.handle.as_str()) {
            Some("its job is gone: cancelled, or done by another runner".into())
        } else {
            None
        };
        match why {
            Some(why) => actions.push(Action::Remove {
                pod: pod.name.clone(),
                runner: pod.runner,
                why,
                failed: (pod.phase == "Failed" && listed.contains(pod.handle.as_str()))
                    .then(|| pod.handle.clone()),
            }),
            None => live += 1,
        }
    }
    for job in waiting(name, pool, jobs, pods) {
        let Some(origin) = origins.get(&job.handle) else {
            continue;
        };
        if let Some(why) = origin.refusal() {
            actions.push(Action::Refuse {
                job: job.clone(),
                why,
            });
        } else if live < pool.max {
            live += 1;
            actions.push(Action::Start(job.clone()));
        }
    }
    actions
}

/// The image an isolation probe in `ci` runs, and the pull secrets for
/// it: the job pods come and go, so a pool's first image, the one its jobs
/// run in. `None` without `uz ci` or a pool.
pub async fn probe_image(context: &str) -> Result<Option<(String, Value)>> {
    use crate::kube::remote::kubectl;
    let config = kubectl(
        context,
        &[
            "-n",
            SYSTEM_NAMESPACE,
            "get",
            "configmap",
            POOLS_CONFIG,
            "--ignore-not-found",
            "-o",
            "json",
        ],
    )
    .await?;
    if config.trim().is_empty() {
        return Ok(None);
    }
    let pools = pools_from_config(&serde_json::from_str(&config)?)?;
    let Some(image) = pools
        .values()
        .find_map(|p| p.labels.values().next().cloned())
    else {
        return Ok(None);
    };
    let pull = kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
            "get",
            "secret",
            PULL_SECRET,
            "--ignore-not-found",
            "-o",
            "name",
        ],
    )
    .await?;
    let pulls = if pull.trim().is_empty() {
        json!([])
    } else {
        json!([{"name": PULL_SECRET}])
    };
    Ok(Some((image, pulls)))
}

/// One job of `uz ci ls`.
#[derive(Debug, Clone, PartialEq)]
pub struct JobRow {
    pub pool: String,
    pub job: String,
    pub name: String,
    pub pod: String,
    pub phase: String,
    pub node: String,
}

/// The jobs in a `pods` list.
pub fn job_rows(list: &Value) -> Vec<JobRow> {
    let mut rows: Vec<JobRow> = list["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let meta = &p["metadata"];
            let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
            Some(JobRow {
                pool: meta["labels"][POOL_LABEL].as_str()?.to_string(),
                job: text(&meta["labels"][JOB_LABEL]),
                name: text(&meta["annotations"]["uzcode.ai/ci-job-name"]),
                pod: text(&meta["name"]),
                phase: text(&p["status"]["phase"]),
                node: text(&p["spec"]["nodeName"]),
            })
        })
        .collect();
    rows.sort_by(|a, b| (&a.pool, &a.job).cmp(&(&b.pool, &b.job)));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> Pool {
        Pool {
            scope: "uzcode".into(),
            labels: BTreeMap::from([
                (
                    "debian".into(),
                    "registry.example.com/uzcode-base:latest".into(),
                ),
                ("node".into(), "node:22-bookworm".into()),
            ]),
            max: 2,
            cpu: Some("2".into()),
            memory: Some("4Gi".into()),
            timeout: "1h".into(),
            cache: false,
        }
    }

    fn setup() -> Setup {
        Setup {
            image: "registry.example.com/uzcode-ci:latest".into(),
            forgejo_url: "https://git.example.com".into(),
            pull_secret: true,
            zoned: true,
            kernel: Kernel::default(),
        }
    }

    fn job(id: i64, handle: &str, status: &str, runs_on: &[&str]) -> Job {
        Job {
            id,
            attempt: 1,
            handle: handle.into(),
            name: "test".into(),
            runs_on: Some(runs_on.iter().map(|s| s.to_string()).collect()),
            status: status.into(),
            repo_id: 7,
            run_id: None,
        }
    }

    /// Every one of `jobs` is the repository's own.
    fn own(jobs: &[Job]) -> HashMap<String, Origin> {
        jobs.iter()
            .map(|j| (j.handle.clone(), Origin::Own))
            .collect()
    }

    fn pod(name: &str, handle: &str, phase: &str, started: u64) -> PodState {
        PodState {
            name: name.into(),
            pool: "uzcode".into(),
            job: "1".into(),
            handle: handle.into(),
            runner: Some(5),
            phase: phase.into(),
            started,
        }
    }

    #[test]
    fn reads_scopes_durations_and_labels() {
        assert_eq!(scope_path("uzcode").unwrap(), "/orgs/uzcode");
        assert_eq!(
            scope_path("uzcode/ci-test").unwrap(),
            "/repos/uzcode/ci-test"
        );
        for bad in ["", "a/b/c", "a b", "/x", "x/"] {
            assert!(scope_path(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_duration("90m").unwrap(), 5400);
        assert_eq!(parse_duration("3h").unwrap(), 10800);
        assert_eq!(parse_duration("45").unwrap(), 45);
        assert!(parse_duration("3d").is_err());
        assert!(parse_duration("h").is_err());
        assert_eq!(
            parse_label("debian=debian:trixie").unwrap(),
            ("debian".into(), "debian:trixie".into())
        );
        assert!(parse_label("debian").is_err());
        assert!(parse_label("a b=x").is_err());
        assert!(check_pool_name("uzcode").is_ok());
        assert!(check_pool_name(&"a".repeat(31)).is_err());
        assert!(check_pool("p", &pool()).is_ok());
        assert!(check_pool("p", &Pool { max: 0, ..pool() }).is_err());
    }

    #[test]
    fn the_pools_file_round_trips() {
        let dir = std::env::temp_dir().join(format!("uz-ci-pools-{}", std::process::id()));
        let path = pools_path(&dir, "core");
        assert!(read_pools(&path).unwrap().is_empty());
        let pools = Pools::from([("uzcode".to_string(), pool())]);
        write_pools(&path, &pools).unwrap();
        assert_eq!(read_pools(&path).unwrap(), pools);
        assert!(path.ends_with(".config/uzcode/kube/core/ci.yaml"));
        let config = pools_config(&pools);
        assert_eq!(pools_from_config(&config).unwrap(), pools);
        std::fs::remove_dir_all(&dir).unwrap();
        // The timeout has a default.
        let p: Pool = serde_yaml::from_str("scope: a\nlabels: {x: y}\nmax: 1\n").unwrap();
        assert_eq!(p.timeout, DEFAULT_TIMEOUT);
    }

    #[test]
    fn a_job_pod_is_kept_away_from_the_node() {
        let runner = Runner {
            id: 5,
            uuid: "u-1".into(),
            token: "secret-token".into(),
        };
        let j = job(301, "h-301", "waiting", &["node"]);
        let (secret, pod) = job_objects(&setup(), "uzcode", &pool(), &j, &runner, 1000);
        assert_eq!(pod["metadata"]["name"], "ci-uzcode-301-1");
        assert_eq!(secret["metadata"]["name"], "ci-uzcode-301-1");
        assert_eq!(secret["stringData"]["token"], "secret-token");
        let spec = &pod["spec"];
        assert_eq!(spec["hostUsers"], false);
        assert_eq!(spec["automountServiceAccountToken"], false);
        assert_eq!(spec["enableServiceLinks"], false);
        assert_eq!(spec["restartPolicy"], "Never");
        assert_eq!(spec["activeDeadlineSeconds"], 3600);
        for key in ["hostNetwork", "hostPID", "hostIPC"] {
            assert!(spec.get(key).is_none(), "{key}");
        }
        assert_eq!(spec["nodeSelector"], json!({ZONE_LABEL: "ci"}));
        assert_eq!(spec["tolerations"][0]["value"], "ci");
        assert_eq!(spec["imagePullSecrets"][0]["name"], "registry");
        let c = &spec["containers"][0];
        assert_eq!(c["image"], "node:22-bookworm");
        assert!(c.get("securityContext").is_none());
        assert_eq!(c["resources"]["limits"]["memory"], "4Gi");
        let args: Vec<&str> = c["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        assert_eq!(args[0], "one-job");
        assert!(args.windows(2).any(|w| w == ["--handle", "h-301"]));
        assert!(args.windows(2).any(|w| w == ["--label", "debian:host"]));
        assert!(args.windows(2).any(|w| w == ["--uuid", "u-1"]));
        assert!(args.contains(&"--wait"));
        // It reports every few seconds, not every one (#305).
        assert!(
            args.windows(2)
                .any(|w| w == ["--config", "/etc/uz-ci/config.yaml"])
        );
        let config = secret["stringData"]["config.yaml"].as_str().unwrap();
        let config: Value = serde_yaml::from_str(config).unwrap();
        assert_eq!(config["runner"]["report_interval"], "5s");
        // The token is a file, never an argument.
        assert!(!args.iter().any(|a| a.contains("secret-token")));
        assert_eq!(pod["metadata"]["annotations"][RUNNER], "5");
        assert_eq!(pod["metadata"]["annotations"][STARTED], "1000");
        // The audit of the untrusted zones finds nothing wrong with it.
        let policy = job_policy(&[], &[80, 443]);
        let problems = crate::kube::probe::pod_problems(&pod, &[policy]);
        assert!(problems.is_empty(), "{problems:?}");
        // Without a zone, no placement.
        let open = Setup {
            zoned: false,
            pull_secret: false,
            ..setup()
        };
        let (_, pod) = job_objects(&open, "uzcode", &pool(), &j, &runner, 0);
        assert!(pod["spec"].get("nodeSelector").is_none());
        assert!(pod["spec"].get("imagePullSecrets").is_none());
        assert!(pod["spec"]["containers"][0].get("envFrom").is_none());
    }

    #[test]
    fn a_job_runs_on_gvisor_once_every_node_it_may_land_on_has_it() {
        let node = |name: &str, zone: Option<&str>, gvisor: bool| {
            let mut n = Node {
                name: name.into(),
                ..Node::default()
            };
            if let Some(zone) = zone {
                n.labels.insert(ZONE_LABEL.into(), zone.into());
                n.taints.push(crate::kube::cluster::Taint {
                    key: ZONE_TAINT_KEY.into(),
                    value: Some(zone.into()),
                    effect: "NoExecute".into(),
                });
            }
            if gvisor {
                n.labels.insert(sandbox::LABEL.into(), "true".into());
            }
            n
        };
        // The zone's nodes are what counts, not the rest.
        let nodes = [
            node("ci-1", Some("ci"), true),
            node("worker-1", None, false),
        ];
        let k = kernel(&nodes);
        assert_eq!(k.runtime_class.as_deref(), Some("gvisor"));
        assert!(k.describe().contains("gVisor"));
        let nodes = [
            node("ci-1", Some("ci"), true),
            node("ci-2", Some("ci"), false),
        ];
        let k = kernel(&nodes);
        assert_eq!(k.runtime_class, None);
        assert_eq!(k.without_gvisor, ["ci-2"]);
        assert!(k.describe().contains("not yet: ci-2"));
        // Without a zone: the workers, not another zone's nodes.
        let nodes = [
            node("ws-1", Some("workspace"), false),
            node("worker-1", None, true),
        ];
        assert_eq!(kernel(&nodes).runtime_class.as_deref(), Some("gvisor"));
        assert_eq!(kernel(&[]).runtime_class, None);
        // Through the controller's environment and back.
        let k = Kernel {
            runtime_class: None,
            without_gvisor: vec!["a".into(), "b".into()],
        };
        let env: BTreeMap<_, _> = kernel_env(&k).into_iter().collect();
        assert_eq!(kernel_from_env(|n| env.get(n).cloned()), k);
        let k = kernel(&[node("ci-1", Some("ci"), true)]);
        let env: BTreeMap<_, _> = kernel_env(&k).into_iter().collect();
        assert_eq!(kernel_from_env(|n| env.get(n).cloned()), k);
        assert_eq!(kernel_from_env(|_| None), Kernel::default());

        // The pod: gVisor's RuntimeClass, and no user namespace on it.
        let runner = Runner {
            id: 5,
            uuid: "u-1".into(),
            token: "t".into(),
        };
        let j = job(301, "h-301", "waiting", &["debian"]);
        let on_gvisor = Setup {
            kernel: k.clone(),
            ..setup()
        };
        let (_, pod) = job_objects(&on_gvisor, "uzcode", &pool(), &j, &runner, 0);
        assert_eq!(pod["spec"]["runtimeClassName"], "gvisor");
        assert_eq!(pod["spec"]["hostUsers"], true);
        let problems = crate::kube::probe::pod_problems(&pod, &[job_policy(&[], &[80, 443])]);
        assert!(problems.is_empty(), "{problems:?}");
        let (_, pod) = job_objects(&setup(), "uzcode", &pool(), &j, &runner, 0);
        assert!(pod["spec"].get("runtimeClassName").is_none());
        assert_eq!(pod["spec"]["hostUsers"], false);
        // The controller learns it from its environment.
        let d = controller(&on_gvisor);
        let env = &d["spec"]["template"]["spec"]["containers"][0]["env"];
        assert!(
            env.as_array()
                .unwrap()
                .iter()
                .any(|e| e["name"] == "UZ_CI_RUNTIME_CLASS" && e["value"] == "gvisor")
        );
    }

    #[test]
    fn a_cached_pool_gets_its_own_prefix_and_key() {
        let runner = Runner {
            id: 5,
            uuid: "u-1".into(),
            token: "t".into(),
        };
        let cached = Pool {
            cache: true,
            ..pool()
        };
        let j = job(301, "h-301", "waiting", &["debian"]);
        let (_, pod) = job_objects(&setup(), "uzcode", &cached, &j, &runner, 0);
        let from = &pod["spec"]["containers"][0]["envFrom"][0]["secretRef"];
        assert_eq!(from["name"], "ci-cache-uzcode");
        assert_eq!(from["optional"], true);

        let secret = cache_secret("uzcode", "s3.example.com", "k");
        assert_eq!(secret["metadata"]["namespace"], NAMESPACE);
        // The controller's sweep of its own secrets leaves it alone.
        assert!(secret["metadata"]["labels"].get(MANAGED_BY).is_none());
        let env = &secret["stringData"];
        assert_eq!(env["SCCACHE_S3_KEY_PREFIX"], "uzcode");
        assert_eq!(env["AWS_ACCESS_KEY_ID"], "ci-cache-uzcode");
        assert_eq!(env["SCCACHE_ENDPOINT"], "s3.example.com");

        let policy = cache_policy("uzcode").to_string();
        assert!(policy.contains("arn:aws:s3:::ci-cache/uzcode/*"));
        assert!(!policy.contains("ci-cache/*"));

        // Off unless asked for, and left out of the file then.
        let p: Pool = serde_yaml::from_str("scope: a\nlabels: {x: y}\nmax: 1\n").unwrap();
        assert!(!p.cache);
        assert!(!serde_yaml::to_string(&p).unwrap().contains("cache"));
    }

    #[test]
    fn the_controller_is_restricted_and_may_only_touch_ci() {
        let d = controller(&setup());
        let pod = &d["spec"]["template"]["spec"];
        assert!(crate::kube::restricted_violations(pod).is_empty());
        // It starts the jobs' pods through the API, so it's on the list.
        assert!(crate::kube::roles::tokens::problems(&d).is_empty());
        assert_eq!(d["spec"]["strategy"]["type"], "Recreate");
        let env = &pod["containers"][0]["env"];
        assert_eq!(env[4]["valueFrom"]["secretKeyRef"]["name"], TOKEN_SECRET);
        let rbac = rbac();
        assert_eq!(rbac[1]["kind"], "Role");
        assert_eq!(rbac[1]["metadata"]["namespace"], NAMESPACE);
        assert_eq!(rbac[1]["rules"][0]["resources"], json!(["pods", "secrets"]));
        let runc = Kernel {
            runtime_class: None,
            without_gvisor: vec!["ci-1".into()],
        };
        let ns = &namespaces(&runc)[0]["metadata"]["labels"];
        assert_eq!(ns[ZONE_TAINT_KEY], "ci");
        assert_eq!(ns["pod-security.kubernetes.io/enforce"], "baseline");
        assert!(ns.get("uzcode.ai/sandbox").is_none());
        let gvisor = Kernel {
            runtime_class: Some("gvisor".into()),
            without_gvisor: vec![],
        };
        let ns = namespaces(&gvisor);
        assert_eq!(ns[0]["metadata"]["labels"]["uzcode.ai/sandbox"], "required");
        assert!(
            ns[1]["metadata"]["labels"]
                .get("uzcode.ai/sandbox")
                .is_none()
        );
    }

    #[test]
    fn starts_what_waits_up_to_max() {
        let jobs = vec![
            job(1, "a", "waiting", &["debian"]),
            job(2, "b", "waiting", &["debian"]),
            job(3, "c", "waiting", &["debian"]),
            job(4, "d", "running", &["debian"]),
            job(5, "", "waiting", &["debian"]),
            job(6, "f", "waiting", &["windows"]),
        ];
        let actions = reconcile("uzcode", &pool(), &jobs, &[], &own(&jobs), 100);
        assert_eq!(
            actions,
            vec![
                Action::Start(jobs[0].clone()),
                Action::Start(jobs[1].clone())
            ]
        );
        // A job with a pod already gets no other, and counts against max.
        let pods = [pod("p-a", "a", "Running", 90)];
        let actions = reconcile("uzcode", &pool(), &jobs, &pods, &own(&jobs), 100);
        assert_eq!(actions, vec![Action::Start(jobs[1].clone())]);
        // Another pool's pods don't count.
        let other = PodState {
            pool: "other".into(),
            ..pod("p-x", "x", "Running", 90)
        };
        let actions = reconcile("uzcode", &pool(), &jobs, &[other], &own(&jobs), 100);
        assert_eq!(actions.len(), 2);
    }

    #[test]
    fn a_job_from_a_fork_never_starts() {
        let jobs = vec![
            job(1, "fork", "waiting", &["debian"]),
            job(2, "untold", "waiting", &["debian"]),
            job(3, "not-asked-yet", "waiting", &["debian"]),
            job(4, "own", "waiting", &["debian"]),
            // Not this pool's to refuse.
            job(5, "elsewhere", "waiting", &["windows"]),
        ];
        let fork = Origin::Fork("pull request #1 from eve/app".into());
        let origins = HashMap::from([
            ("fork".to_string(), fork.clone()),
            ("untold".into(), Origin::Unknown("no idea".into())),
            ("own".into(), Origin::Own),
            ("elsewhere".into(), fork.clone()),
        ]);
        let refused = |i: usize, o: &Origin| Action::Refuse {
            job: jobs[i].clone(),
            why: o.refusal().unwrap(),
        };
        let expected = [
            refused(0, &fork),
            refused(1, &Origin::Unknown("no idea".into())),
        ];
        let actions = reconcile("uzcode", &pool(), &jobs, &[], &origins, 100);
        assert_eq!(actions[..2], expected);
        assert_eq!(actions[2..], [Action::Start(jobs[3].clone())]);
        // A full pool still refuses: that takes no pod.
        let full = [pod("a", "x", "Running", 90), pod("b", "y", "Running", 90)];
        let actions = reconcile("uzcode", &pool(), &jobs, &full, &origins, 100);
        assert_eq!(actions, expected);
        // Nothing told: nothing starts.
        assert!(reconcile("uzcode", &pool(), &jobs, &[], &HashMap::new(), 100).is_empty());
        let log = refusal_log(&fork.refusal().unwrap()).join("\n");
        assert!(log.contains("pull request #1 from eve/app"), "{log}");
    }

    #[test]
    fn removes_what_is_done_stuck_or_gone() {
        let jobs = vec![job(1, "a", "running", &["debian"])];
        let pods = [
            pod("done", "a", "Succeeded", 0),
            pod("failed", "z", "Failed", 0),
            pod("stuck", "a", "Pending", 0),
            pod("gone", "y", "Running", 10_000 - ORPHAN_GRACE - 1),
            pod("young", "w", "Pending", 10_000 - 10),
            pod("fine", "a", "Running", 9_000),
        ];
        let removed: Vec<String> = reconcile("uzcode", &pool(), &jobs, &pods, &own(&jobs), 10_000)
            .into_iter()
            .filter_map(|a| match a {
                Action::Remove { pod, .. } => Some(pod),
                Action::Start(_) | Action::Refuse { .. } => None,
            })
            .collect();
        assert_eq!(removed, ["done", "failed", "stuck", "gone"]);
        // A runner that failed with its job still there: tried again later.
        let pods = [pod("p", "a", "Failed", 0)];
        let failed: Vec<_> = reconcile("uzcode", &pool(), &jobs, &pods, &own(&jobs), 10)
            .into_iter()
            .filter_map(|a| match a {
                Action::Remove { failed, .. } => failed,
                Action::Start(_) | Action::Refuse { .. } => None,
            })
            .collect();
        assert_eq!(failed, ["a"]);
    }

    #[test]
    fn knows_its_runners() {
        let j = job(301, "h", "waiting", &[]);
        assert_eq!(runner_name("uzcode", &j), "uz-ci-uzcode-301-1");
        assert!(is_pools_runner("uzcode", "uz-ci-uzcode-301-1"));
        assert!(!is_pools_runner("uz", "uz-ci-uzcode-301-1"));
        assert!(!is_pools_runner("uzcode", "my-runner"));
        let j = job(1, "h", "waiting", &["nope", "node"]);
        assert_eq!(image_for(&pool(), &j), "node:22-bookworm");
        let j = job(1, "h", "waiting", &[]);
        assert_eq!(
            image_for(&pool(), &j),
            "registry.example.com/uzcode-base:latest"
        );
    }

    #[test]
    fn reads_the_pods() {
        let list = json!({"items": [{
            "metadata": {"name": "ci-uzcode-1-1",
                "labels": {POOL_LABEL: "uzcode", JOB_LABEL: "1"},
                "annotations": {HANDLE: "h", RUNNER: "5", STARTED: "100", "uzcode.ai/ci-job-name": "build"}},
            "spec": {"nodeName": "ci-1"},
            "status": {"phase": "Running"},
        }, {"metadata": {"name": "probe", "labels": {}}}]});
        let states = pod_states(&list);
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].runner, Some(5));
        assert_eq!(states[0].started, 100);
        let rows = job_rows(&list);
        assert_eq!(rows[0].name, "build");
        assert_eq!(rows[0].node, "ci-1");
    }
}
