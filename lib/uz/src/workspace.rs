// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz workspace` (`uz ws`): a dev container of your own on the cluster,
//! the Debian trixie image from `lib/base`, reached over SSH as you: the
//! same login name and uid you have on this machine, with sudo.
//!
//! Each workspace is a Deployment `ws-<name>` in the `workspace`
//! namespace with one pod, its home on a volume of its own, so stopping,
//! starting or a new image keeps what is in `/home`. Your public keys go
//! in a ConfigMap; a change to them restarts the pod to pick them up.
//!
//! A workspace runs code nobody vouched for, as root if it likes, so once
//! the cluster has a `workspace` zone (`uz kube enable HOST --zone
//! workspace`, ADR-0001) the pods run on its nodes and nowhere else: the
//! namespace is labelled `uzcode.ai/zone=workspace`, which lets its pods
//! tolerate the zone's taint.
//!
//! Root in a workspace is not root on the node. Once the nodes it runs on
//! have gVisor, it runs on gVisor's kernel (the `gvisor-workspace`
//! RuntimeClass, #234), not the node's; `uz ws up` says when it can't yet,
//! and until then the pod runs on runc in a user namespace of its own
//! (`hostUsers: false`; runsc can't join one yet). Either way it mounts no
//! service account token, and the namespace enforces Pod Security
//! `baseline`, so no host namespaces, hostPath or privileged mode either.
//!
//! Nothing is open to the outside: SSH goes through `kubectl exec` into
//! the workspace's sshd (`uz workspace proxy`, the ProxyCommand), so
//! whoever can reach the cluster with kubectl can reach their workspace
//! and no one else. Not `kubectl port-forward`: a workspace on gVisor has
//! a network stack of its own, which a port-forward doesn't reach; `uz
//! forward ws` brings its ports home over `kubectl exec` for the same
//! reason. Going out, [`network_policy`] lets a workspace reach
//! DNS, the internet and the edge's public ports, and nothing of the
//! cluster: no node, no other namespace's pods or Services, not the cloud's
//! metadata address. `uz ws up` and `uz kube sync` write it from the nodes
//! the cluster has at the time. One that drives is ours, so it reaches the
//! controllers' API as well ([`drive_policy`]), from `uz ws up --drive` on.

//!
//! The objects and the policy themselves are in the `workspace_spec`
//! crate, which `uzcoded` makes them with too when the console asks.

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use std::path::Path;

use crate::kube::cluster::{Node, ZONE_TAINT_KEY};

pub use workspace_spec::{
    CONTAINER, DRIVES, LABEL, NAMESPACE, POLICY, PULL_SECRET, RUNTIME_CLASS, SSH_PORT, SSHD_INETD,
    Spec, User, ZONE, claim, edge_ports, manifests, namespace, object, start_patch,
};

/// The home volume's size: the one `asked` for, else with `drive` what a
/// full build of uzcode needs, else the config's or the default.
pub fn home_size(asked: Option<String>, drive: bool, config: Option<String>) -> String {
    let usual = match drive {
        true => Some(workspace_spec::DRIVE_SIZE.to_string()),
        false => config,
    };
    asked
        .or(usual)
        .unwrap_or_else(|| workspace_spec::DEFAULT_SIZE.to_string())
}

/// The kubectl arguments that run `command` in workspace `name` on
/// `context`, with this side's stdin on its stdin.
pub fn exec_args(context: &str, name: &str, command: &[&str]) -> Vec<String> {
    let target = format!("deploy/{}", object(name));
    [
        "--context",
        context,
        "-n",
        NAMESPACE,
        "exec",
        "-i",
        &target,
        "-c",
        CONTAINER,
        "--",
    ]
    .iter()
    .chain(command)
    .map(|s| s.to_string())
    .collect()
}

/// The nodes `uz ws up` would put a workspace on that have no gVisor yet,
/// as a line to say, or none when it runs on gVisor.
pub fn runc_note(nodes: &[Node]) -> Option<String> {
    let nodes = policy_nodes(nodes);
    if workspace_spec::runtime_class(&nodes).is_some() {
        return None;
    }
    let missing = workspace_spec::without_gvisor(&nodes);
    Some(format!(
        "the workspace runs on runc, the node's own kernel, until every node it may run on \
         has gVisor ({}=true, set by a recent uzcoded); not yet: {}",
        workspace_spec::GVISOR_LABEL,
        if missing.is_empty() {
            "no node takes it".to_string()
        } else {
            missing.join(", ")
        }
    ))
}

/// The RuntimeClass for a workspace on the cluster's `nodes`; see
/// [`workspace_spec::runtime_class`].
pub fn runtime_class(nodes: &[Node]) -> Option<String> {
    workspace_spec::runtime_class(&policy_nodes(nodes))
}

/// What a workspace that drives (`uz ws up NAME --drive`) runs next to its
/// sshd: `uz --drive --silent`, as its user, on the board under the
/// workspace's name.
///
/// Its keys are the Secret [`DRIVE_SECRET`] of the workspaces' namespace,
/// one for all that drive: the item `drive` in the collection `workspace`
/// of the vault's `core`, which [`vault-sync`](crate::kube::roles::vault_sync)
/// keeps there and restarts them on a change of. Nothing is copied from this
/// machine. The pod mounts it for root; [`DRIVE_SCRIPT`] hands it to the user
/// outside `/home`, so none of it stays on the volume.
///
/// The Secret's keys are [`DRIVE_NEEDS`]; `kubeconfig`, which becomes uz's
/// `KUBECONFIG`; `env.NAME`, which becomes `NAME` in its environment
/// (`env.HCLOUD_TOKEN`); and any other is a key of `agent.yaml`, with dots
/// for what's nested: `providers.claude.api_key`. With a kubeconfig it works
/// on the cluster: [`drive_policy`] lets it reach the API.
/// What's no secret is in a ConfigMap instead: [`DriveConfig`].
pub struct Drive {
    /// The board's API, `https://api.example.com`.
    pub api: String,
    /// The forge repositories are cloned from, `https://git.example.com`.
    pub forge: String,
    pub config: DriveConfig,
}

/// The ConfigMap [`DRIVE_SECRET`], beside the Secret: what the workspaces
/// that drive run on, without the keys. It goes in the pod's environment, so
/// an `up` after a change restarts it.
#[derive(Debug, Clone)]
pub struct DriveConfig {
    /// Who the commits are by.
    pub author: String,
    pub email: String,
    /// Settings of `agent.yaml`, the key of that name.
    pub agent: Map<String, Value>,
}

impl DriveConfig {
    /// Reads `configmap`, as the cluster has it. What's wrong with it is said
    /// here, not in a pod's log: a setting uz doesn't know, or a key, which
    /// belongs in the vault.
    pub fn read(configmap: Option<&Value>) -> Result<DriveConfig> {
        let at = format!("the ConfigMap {NAMESPACE}/{DRIVE_SECRET}");
        let Some(configmap) = configmap else {
            bail!(
                "there is no {}: it has author and email, who the commits are by, and \
                 agent.yaml, the settings that are no keys",
                at.trim_start_matches("the ")
            );
        };
        let text = |key: &str| configmap["data"][key].as_str().unwrap_or_default().trim();
        let needed = |key: &str| match text(key) {
            "" => bail!("{at} has no {key}"),
            value => Ok(value.to_string()),
        };
        let agent: Option<Map<String, Value>> = serde_yaml::from_str(text("agent.yaml"))
            .with_context(|| format!("agent.yaml in {at}"))?;
        let agent = agent.unwrap_or_default();
        if let Some(key) = secret_in("", &agent) {
            bail!(
                "{key} in {at} is a secret: it goes in the vault, as the field {key} of the \
                 item {DRIVE_SECRET}"
            );
        }
        crate::providers::parse_settings(text("agent.yaml"))
            .with_context(|| format!("agent.yaml in {at}"))?;
        Ok(DriveConfig {
            author: needed("author")?,
            email: needed("email")?,
            agent,
        })
    }
}

/// The first key or token in `map`, by its path.
fn secret_in(at: &str, map: &Map<String, Value>) -> Option<String> {
    map.iter().find_map(|(name, value)| {
        let path = format!("{at}{name}");
        match value {
            Value::Object(map) => secret_in(&format!("{path}."), map),
            _ => (name.ends_with("key") || name.ends_with("token")).then_some(path),
        }
    })
}

/// The Secret drive's keys are in, and the ConfigMap with the rest.
pub const DRIVE_SECRET: &str = "drive";
/// What it can't do without, beside a provider: uz-drive's API key
/// (`uz work drive-key`) and a token that pushes to the forge.
const DRIVE_NEEDS: [&str; 2] = ["drive_api_key", "forge_token"];
/// Where the pod has the Secret.
const DRIVE_MOUNT: &str = "/etc/uzcode-drive";

/// The command of a workspace that drives. The image's entrypoint is the
/// pod's main process as in any workspace; beside it, once it has made the
/// user and sshd answers, uz runs over and over: it ends when a turn fails
/// (the model's API is down), and takes its package up again a minute later.
const DRIVE_SCRIPT: &str = include_str!("workspace_drive.sh");

impl Drive {
    /// The board and the forge of the cluster `context`, with its `config`.
    pub fn find(context: &str, config: DriveConfig) -> Result<Drive> {
        let api = match crate::flag::value(None, "--api") {
            Some(api) => crate::login::address(&api)?,
            None => crate::work::Where::find(None, None, None, Some(context.into()))?.api,
        };
        Ok(Drive {
            api,
            forge: crate::work::forge()?,
            config,
        })
    }

    /// Makes the Deployment in `objects` ([`manifests`] for `name`) one
    /// that drives.
    pub fn add_to(&self, name: &str, objects: &mut [Value]) {
        for deployment in objects.iter_mut().filter(|o| o["kind"] == "Deployment") {
            let template = &mut deployment["spec"]["template"];
            template["metadata"]["labels"][DRIVES] = json!("true");
            let pod = &mut template["spec"];
            let main = &mut pod["containers"][0];
            main["command"] = json!(["/usr/bin/tini", "--", "/bin/bash", "-c", DRIVE_SCRIPT]);
            if let Some(env) = main["env"].as_array_mut() {
                env.extend([
                    json!({"name": "UZ_DRIVE_NAME", "value": name}),
                    json!({"name": "UZ_API", "value": self.api}),
                    json!({"name": "UZ_FORGE", "value": self.forge}),
                    // Made new on each start: uz may remove files there
                    // without asking.
                    json!({"name": "UZ_EPHEMERAL", "value": "1"}),
                    // For the script.
                    json!({"name": "UZ_DRIVE_AUTHOR", "value": self.config.author}),
                    json!({"name": "UZ_DRIVE_EMAIL", "value": self.config.email}),
                    json!({"name": "UZ_DRIVE_AGENT", "value": json!(self.config.agent).to_string()}),
                ]);
            }
            if let Some(mounts) = main["volumeMounts"].as_array_mut() {
                mounts.push(json!({"name": "drive", "mountPath": DRIVE_MOUNT, "readOnly": true}));
            }
            if let Some(volumes) = pod["volumes"].as_array_mut() {
                volumes.push(json!({
                    "name": "drive",
                    "secret": {"secretName": DRIVE_SECRET, "defaultMode": 0o400},
                }));
            }
        }
    }
}

/// Why nothing can drive on `secret`, [`DRIVE_SECRET`] as the cluster has
/// it, by the names of its keys.
pub fn drive_problem(secret: Option<&Value>) -> Option<String> {
    let how = format!(
        "in the vault's core organization, the item {DRIVE_SECRET} of the collection {NAMESPACE} \
         is what vault-sync makes it from (with {NAMESPACE} in vault_sync_namespaces)"
    );
    let Some(secret) = secret else {
        return Some(format!(
            "there is no Secret {NAMESPACE}/{DRIVE_SECRET}: {how}"
        ));
    };
    let has = |key: &str| secret["data"][key].as_str().is_some_and(|v| !v.is_empty());
    let mut missing: Vec<&str> = DRIVE_NEEDS.into_iter().filter(|k| !has(k)).collect();
    let provider = secret["data"]
        .as_object()
        .is_some_and(|d| d.keys().any(|k| k.starts_with("providers.")));
    if !provider {
        missing.push("providers.claude.api_key (or another provider's)");
    }
    (!missing.is_empty()).then(|| {
        format!(
            "the Secret {NAMESPACE}/{DRIVE_SECRET} has no {}: {how}",
            missing.join(", ")
        )
    })
}

/// Whether a workspace's Deployment is one that drives. One from before the
/// label has it as an annotation.
fn drives(deployment: &Value) -> bool {
    let pod = &deployment["spec"]["template"]["metadata"];
    [&pod["labels"], &pod["annotations"]]
        .iter()
        .any(|m| m[DRIVES].is_string())
}

/// You on this machine: `name`, else `$USER` (or `$LOGNAME`), with the
/// uid that owns `home`, so files you copy back and forth keep their owner.
pub fn local_user(home: &Path, name: Option<String>) -> Result<User> {
    use std::os::unix::fs::MetadataExt;
    let name = name
        .or_else(|| std::env::var("USER").ok())
        .or_else(|| std::env::var("LOGNAME").ok())
        .filter(|n| !n.is_empty())
        .context("USER is not set; pass --user")?;
    check_user(&name)?;
    let uid = std::fs::metadata(home)
        .with_context(|| format!("reading {}", home.display()))?
        .uid();
    // root's home on the laptop is no reason to be uid 0 in there.
    let uid = if uid == 0 { 1000 } else { uid };
    Ok(User { name, uid })
}

/// A login name useradd takes, and not root.
pub fn check_user(name: &str) -> Result<()> {
    if !workspace_spec::valid_user(name) {
        bail!(
            "'{name}' can't be the workspace user: pass --user with up to 32 lowercase letters, digits, _ and -"
        );
    }
    Ok(())
}

/// What the policy needs of `nodes`.
fn policy_nodes(nodes: &[Node]) -> Vec<workspace_spec::Node> {
    nodes
        .iter()
        .map(|n| workspace_spec::Node {
            name: n.name.clone(),
            gvisor: n.label(workspace_spec::GVISOR_LABEL) == Some("true"),
            addresses: n.addresses.clone(),
            pod_cidrs: n.pod_cidrs.clone(),
            control_plane: n.control_plane,
            zone: n
                .label(workspace_spec::ZONE_LABEL)
                .unwrap_or_default()
                .to_string(),
            zone_tainted: n.taints.iter().any(|t| t.key == ZONE_TAINT_KEY),
        })
        .collect()
}

/// The workspaces' NetworkPolicy for the cluster's `nodes`; see
/// [`workspace_spec::network_policy`].
pub fn network_policy(nodes: &[Node], edge_ports: &[u16]) -> Value {
    workspace_spec::network_policy(&policy_nodes(nodes), edge_ports)
}

/// What the workspaces that drive reach on top of it: the API of the
/// controllers among `nodes`; see [`workspace_spec::drive_policy`].
pub fn drive_policy(nodes: &[Node]) -> Option<Value> {
    workspace_spec::drive_policy(&policy_nodes(nodes))
}

/// [`network_policy`] for the pods of any untrusted zone's `namespace`
/// (the CI jobs too), named `name`.
pub fn untrusted_policy(namespace: &str, name: &str, nodes: &[Node], edge_ports: &[u16]) -> Value {
    workspace_spec::untrusted_policy(namespace, name, &policy_nodes(nodes), edge_ports)
}

/// The going-out half of [`untrusted_policy`] for the cluster's `nodes`,
/// with the edge's UDP ports `edge_udp` too; see
/// [`workspace_spec::egress_policy`].
pub fn egress_policy(
    namespace: &str,
    name: &str,
    nodes: &[Node],
    edge_ports: &[u16],
    edge_udp: &[u16],
) -> Value {
    workspace_spec::egress_policy(namespace, name, &policy_nodes(nodes), edge_ports, edge_udp)
}

/// The host name ssh and VS Code know the workspace by.
pub fn host_alias(name: &str) -> String {
    format!("uz-ws-{name}")
}

/// A workspace name has to make a DNS label once `ws-` is in front.
pub fn check_name(name: &str) -> Result<()> {
    if !workspace_spec::valid_name(name) {
        bail!(
            "'{name}' can't be a workspace name: use up to 50 lowercase letters, digits and dashes"
        );
    }
    Ok(())
}

/// The public keys in `~/.ssh/*.pub`, or in `files` when given, one per
/// line. Hidden files are skipped, like the `._*.pub` macOS leaves behind
/// when copying a key.
pub fn authorized_keys(home: &Path, files: &[std::path::PathBuf]) -> Result<String> {
    let files = if files.is_empty() {
        let dir = home.join(".ssh");
        let mut found: Vec<_> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "pub"))
            .filter(|p| {
                !p.file_name()
                    .is_some_and(|n| n.as_encoded_bytes().starts_with(b"."))
            })
            .collect();
        found.sort();
        if found.is_empty() {
            bail!(
                "no public key in {}; make one with `ssh-keygen -t ed25519` or pass --key",
                dir.display()
            );
        }
        found
    } else {
        files.to_vec()
    };
    let mut keys = String::new();
    for file in &files {
        let text =
            std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
        for line in text.lines().map(str::trim) {
            if !line.is_empty() && !line.starts_with('#') {
                keys += line;
                keys.push('\n');
            }
        }
    }
    if keys.is_empty() {
        bail!("no keys in the public key files");
    }
    Ok(keys)
}

/// `word` as one word for sh, quoted only when it has to be.
pub fn sh_quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./:@=+,".contains(&b));
    if plain {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// The ProxyCommand that reaches workspace `name` on `context`.
pub fn proxy_command(exe: &str, context: &str, name: &str) -> String {
    format!(
        "{} proxy --context {} {}",
        sh_quote(exe),
        sh_quote(context),
        sh_quote(name)
    )
}

/// The `~/.ssh/config` entry for workspace `name`: `ssh <name>` and
/// `ssh uz-ws-<name>` both reach it. The way in is the cluster's API over
/// TLS, so the workspace's host key is taken quietly the first time and
/// checked from then on.
pub fn ssh_config(name: &str, user: &str, proxy: &str) -> String {
    format!(
        "Host {name} {alias}\n  \
           HostName {alias}\n  \
           User {user}\n  \
           ProxyCommand {proxy}\n  \
           StrictHostKeyChecking accept-new\n  \
           LogLevel ERROR\n  \
           ServerAliveInterval 30\n",
        alias = host_alias(name)
    )
}

/// Where `uz workspace up` writes the entry, for `Include config.d/*` in
/// `~/.ssh/config`.
pub fn ssh_config_path(home: &Path, name: &str) -> std::path::PathBuf {
    home.join(".ssh/config.d")
        .join(format!("{}.conf", host_alias(name)))
}

/// Whether `~/.ssh/config` reads `~/.ssh/config.d`.
pub fn includes_config_d(config: &str) -> bool {
    config.lines().any(|l| {
        let mut words = l.split_whitespace();
        words
            .next()
            .is_some_and(|w| w.eq_ignore_ascii_case("include"))
            && words.any(|w| w.contains("config.d/"))
    })
}

/// What `uz workspace settings` prints: the ssh entry and how to open the
/// workspace in VS Code with it.
pub fn settings(name: &str, user: &str, context: &str, proxy: &str) -> String {
    let alias = host_alias(name);
    let entry = ssh_config(name, user, proxy);
    format!(
        "\
Workspace {name} on {context}

1. SSH

   `uz workspace up` puts this in ~/.ssh/config.d/{alias}.conf, which
   ~/.ssh/config reads with `Include config.d/*`:

{entry}
   Then `ssh {name}` gets you a shell as {user}, the same name you
   have here, with sudo. scp, rsync and
   `ssh -L 8080:localhost:8080 {name}` work as you'd expect.
   `uz forward ws/{name}` brings home whatever listens in it, as it
   opens, without ssh.
   `uz workspace ssh {name}` does the same without the config.

2. VS Code

   a. Install the \"Remote - SSH\" extension (ms-vscode-remote.remote-ssh):
        code --install-extension ms-vscode-remote.remote-ssh
   b. Command Palette (Ctrl+Shift+P) > \"Remote-SSH: Connect to Host...\"
      > {name}. VS Code puts its server in the workspace and you're
      working inside the dev container.
   c. File > Open Folder > /home/{user} (or a repository you cloned there).
      Extensions you install now install in the workspace.

   Or straight from a terminal:
        code --remote ssh-remote+{name} /home/{user}

   The workspace is the dev container: the terminal, the debugger and
   the language servers all run there, on the cluster, not on your laptop.
   Extensions you always want there go in your VS Code settings:
        \"remote.SSH.defaultExtensions\": [\"rust-lang.rust-analyzer\"]

Good to know

   - /home is the workspace's own volume: it stays when you stop, start or
     update the workspace. The rest of the container is new on each start,
     so install tools with sudo apt again, or keep them under ~.
   - `uz workspace stop {name}` frees the cluster while you're away;
     ssh says so if you connect to a stopped one.
   - Your keys are the ones from ~/.ssh/*.pub at `uz workspace up`; run it
     again after adding one.
"
    )
}

/// One row of `uz workspace ls`, from a Deployment.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub name: String,
    pub state: String,
    pub image: String,
    /// It runs `uz --drive` ([`Drive`]).
    pub drives: bool,
}

/// The workspaces in a `kubectl get deploy -o json` list.
pub fn rows(list: &Value) -> Vec<Row> {
    let mut rows: Vec<Row> = list["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| {
            let name = d["metadata"]["labels"][LABEL].as_str()?.to_string();
            let want = d["spec"]["replicas"].as_u64().unwrap_or(1);
            let ready = d["status"]["readyReplicas"].as_u64().unwrap_or(0);
            let state = match (want, ready) {
                (0, _) => "stopped",
                (_, 0) => "starting",
                _ => "running",
            };
            let image = d["spec"]["template"]["spec"]["containers"][0]["image"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            Some(Row {
                name,
                state: state.into(),
                image,
                drives: drives(d),
            })
        })
        .collect();
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::cluster::ZONE_LABEL;
    use crate::kube::roles::envoy_gateway::{CLASS, NAMESPACE as EDGE_NAMESPACE, OWNING_CLASS};

    #[test]
    fn the_spec_names_what_the_cluster_does() {
        assert_eq!(workspace_spec::ZONE_LABEL, ZONE_LABEL);
        assert_eq!(workspace_spec::ZONE_TAINT_KEY, ZONE_TAINT_KEY);
        assert_eq!(workspace_spec::EDGE_NAMESPACE, EDGE_NAMESPACE);
        assert_eq!(workspace_spec::EDGE_CLASS, CLASS);
        assert_eq!(workspace_spec::OWNING_CLASS, OWNING_CLASS);
        assert_eq!(RUNTIME_CLASS, crate::kube::roles::sandbox::WORKSPACE_CLASS);
        assert_eq!(
            workspace_spec::GVISOR_LABEL,
            crate::kube::roles::sandbox::WORKSPACE_LABEL
        );
    }

    #[test]
    fn reaches_the_workspace_over_exec() {
        assert_eq!(
            exec_args("core", "ada", &SSHD_INETD).join(" "),
            "--context core -n workspace exec -i deploy/ws-ada -c workspace -- \
             /usr/sbin/sshd -i -e -o LogLevel=ERROR"
        );
    }

    #[test]
    fn says_why_it_stays_on_runc() {
        let mut nodes = core();
        assert!(runtime_class(&nodes).is_none());
        let note = runc_note(&nodes).unwrap();
        assert!(note.ends_with("not yet: workspace-1"), "{note}");
        // The edge's gVisor alone isn't enough: no sudo there.
        nodes[3]
            .labels
            .insert("uzcode.ai/gvisor".into(), "true".into());
        assert!(runtime_class(&nodes).is_none());
        nodes[3]
            .labels
            .insert("uzcode.ai/gvisor-workspace".into(), "true".into());
        assert_eq!(runtime_class(&nodes).as_deref(), Some("gvisor-workspace"));
        assert!(runc_note(&nodes).is_none());
    }

    fn spec() -> Spec {
        Spec {
            name: "ada".into(),
            image: "registry.example.com/uzcode-base:latest".into(),
            user: User {
                name: "hg".into(),
                uid: 1001,
            },
            pull_secret: true,
            size: "20Gi".into(),
            class: None,
            cpu: Some("2".into()),
            memory: None,
            zoned: false,
            runtime_class: None,
        }
    }

    #[test]
    fn names() {
        assert!(check_name("ada").is_ok());
        assert!(check_name("ada-2").is_ok());
        for bad in ["", "Ada", "-a", "a-", "a_b", &"a".repeat(51)] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        assert_eq!(object("ada"), "ws-ada");
        assert_eq!(host_alias("ada"), "uz-ws-ada");
    }

    #[test]
    fn makes_the_objects() {
        let m = manifests(&spec(), "ssh-ed25519 AAAA ada\n");
        let kinds: Vec<_> = m.iter().map(|o| o["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["ConfigMap", "Deployment", "Service"]);
        assert_eq!(m[0]["data"]["authorized_keys"], "ssh-ed25519 AAAA ada\n");
        let pod = &m[1]["spec"]["template"]["spec"];
        assert_eq!(pod["hostname"], "ada");
        assert_eq!(pod["imagePullSecrets"][0]["name"], "registry");
        assert_eq!(pod["containers"][0]["imagePullPolicy"], "Always");
        assert_eq!(pod["containers"][0]["resources"]["requests"]["cpu"], "2");
        let env = &pod["containers"][0]["env"];
        assert_eq!(env[0], json!({"name": "UZCODE_USER", "value": "hg"}));
        assert_eq!(env[1], json!({"name": "UZCODE_UID", "value": "1001"}));
        assert_eq!(
            pod["volumes"][0]["persistentVolumeClaim"]["claimName"],
            "ws-ada"
        );
        assert_eq!(m[1]["spec"]["strategy"]["type"], "Recreate");
        assert_eq!(m[2]["spec"]["selector"][LABEL], "ada");
        assert!(claim(&spec())["spec"].get("storageClassName").is_none());
        // Root in here is not root on the node, and holds no token.
        assert_eq!(pod["hostUsers"], false);
        assert_eq!(pod["automountServiceAccountToken"], false);
        assert_eq!(pod["enableServiceLinks"], false);
        // Pod Security baseline lets it in, and holds the namespace to it.
        let labels = &namespace(None)["metadata"]["labels"];
        assert_eq!(labels["pod-security.kubernetes.io/enforce"], "baseline");
        for key in ["hostNetwork", "hostPID", "hostIPC"] {
            assert!(pod.get(key).is_none(), "{key}");
        }
        for v in pod["volumes"].as_array().unwrap() {
            assert!(v.get("hostPath").is_none());
        }
        assert!(pod["containers"][0].get("securityContext").is_none());
        // No zone, no placement.
        assert!(pod.get("nodeSelector").is_none());
        assert!(pod.get("tolerations").is_none());
    }

    fn drive_config(agent: &str) -> Result<DriveConfig> {
        DriveConfig::read(Some(&json!({"data": {
            "author": "Ada", "email": "ada@example.com", "agent.yaml": agent,
        }})))
    }

    #[test]
    fn drives_config_takes_settings_but_no_secrets() {
        let good = drive_config("model: m1\nprovider_order: [claude]\nskills: [uz]\n").unwrap();
        assert_eq!(good.author, "Ada");
        assert_eq!(good.agent["provider_order"][0], "claude");
        assert!(drive_config("").unwrap().agent.is_empty());
        let why = |agent| format!("{:#}", drive_config(agent).unwrap_err());
        let secret = why("search: {parallel: {api_key: s3cret}}");
        assert!(secret.contains("search.parallel.api_key") && secret.contains("vault"));
        assert!(!secret.contains("s3cret"), "{secret}");
        assert!(why("modle: m1").contains("modle"));
        let none = format!("{:#}", DriveConfig::read(None).unwrap_err());
        assert!(none.contains("no ConfigMap workspace/drive"), "{none}");
        let empty = DriveConfig::read(Some(&json!({"data": {"author": "Ada"}})));
        assert!(empty.unwrap_err().to_string().contains("no email"));
    }

    #[test]
    fn one_that_drives_runs_uz_next_to_its_sshd() {
        let drive = Drive {
            api: "https://api.example.com".into(),
            forge: "https://git.example.com".into(),
            config: drive_config("model: m1").unwrap(),
        };
        let mut m = manifests(&spec(), "");
        assert!(!drives(&m[1]));
        drive.add_to("ada", &mut m);
        assert!(drives(&m[1]));
        // The label drive-api goes by, not in the Deployment's selector.
        let template = &m[1]["spec"]["template"];
        assert_eq!(template["metadata"]["labels"][DRIVES], "true");
        assert!(
            m[1]["spec"]["selector"]["matchLabels"]
                .get(DRIVES)
                .is_none()
        );
        let pod = &m[1]["spec"]["template"]["spec"];
        let main = &pod["containers"][0];
        assert_eq!(main["command"][0], "/usr/bin/tini");
        assert_eq!(
            main["env"][2],
            json!({"name": "UZ_DRIVE_NAME", "value": "ada"})
        );
        assert_eq!(main["env"][3]["value"], "https://api.example.com");
        assert_eq!(
            main["env"][5],
            json!({"name": "UZ_EPHEMERAL", "value": "1"})
        );
        assert_eq!(main["env"][6]["value"], "Ada");
        assert_eq!(main["env"][8]["value"], r#"{"model":"m1"}"#);
        assert_eq!(main["volumeMounts"][2]["mountPath"], "/etc/uzcode-drive");
        // A volume of the pod: that's how vault-sync knows to restart it.
        assert_eq!(pod["volumes"][2]["secret"]["secretName"], "drive");
    }

    #[test]
    fn one_that_drives_gets_room_for_a_full_build() {
        let size = |asked: Option<&str>, drive, config: Option<&str>| {
            home_size(asked.map(Into::into), drive, config.map(Into::into))
        };
        assert_eq!(size(None, false, None), "20Gi");
        assert_eq!(size(None, false, Some("10Gi")), "10Gi");
        // The config's is for the workspaces people work in.
        assert_eq!(size(None, true, Some("10Gi")), "40Gi");
        assert_eq!(size(Some("60Gi"), true, None), "60Gi");
    }

    #[test]
    fn says_what_drives_secret_lacks() {
        assert!(drive_problem(None).unwrap().contains("workspace/drive"));
        let mut secret = json!({"data": {
            "drive_api_key": "eA==", "forge_token": "eA==",
        }});
        let why = drive_problem(Some(&secret)).unwrap();
        assert!(why.contains("providers.") && !why.contains("forge_token"));
        secret["data"]["providers.claude.api_key"] = json!("eA==");
        assert_eq!(drive_problem(Some(&secret)), None);
        secret["data"]["forge_token"] = json!("");
        assert!(
            drive_problem(Some(&secret))
                .unwrap()
                .contains("forge_token")
        );
    }

    /// The script's own Python, on a folder like the one the pod mounts.
    #[test]
    fn the_config_and_the_secrets_keys_become_agent_yaml() {
        let python = DRIVE_SCRIPT
            .split_once("<<'PY'\n")
            .and_then(|(_, rest)| rest.split_once("\nPY\n"))
            .unwrap()
            .0;
        let dir = std::env::temp_dir().join(format!("uz-drive-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("..data")).unwrap();
        for (key, value) in [
            ("providers.claude.api_key", "k: 1\n"),
            ("drive_api_key", "k2"),
            ("forge_token", "t0k3n"),
            ("author", "Ada"),
            ("email", "ada@example.com"),
            ("kubeconfig", "clusters: [k8s]"),
            ("env.HCLOUD_TOKEN", "hc10ud"),
        ] {
            std::fs::write(dir.join(key), value).unwrap();
        }
        let out = std::process::Command::new("python3")
            .args(["-c", python])
            .arg(&dir)
            .env(
                "UZ_DRIVE_AGENT",
                r#"{"model": "m1", "drive_api_key": "old", "providers": {"claude": {"models": ["m1"]}}}"#,
            )
            .output()
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        for no in ["t0k3n", "k8s", "hc10ud"] {
            assert!(!text.contains(no), "{text}");
        }
        let providers = crate::providers::parse(&text).unwrap();
        assert_eq!(providers[0].name, "claude");
        assert_eq!(providers[0].key, "k: 1");
        let read: Value = serde_yaml::from_str(&text).unwrap();
        assert_eq!(read["drive_api_key"], "k2");
        assert_eq!(read["model"], "m1");
        assert_eq!(read["providers"]["claude"]["models"][0], "m1");
        assert!(read.get("author").is_none());
    }

    /// The script's own `exports`, read back by a shell as uz's is.
    #[test]
    fn the_secrets_env_and_kubeconfig_are_uzs_environment() {
        let body = DRIVE_SCRIPT
            .split_once("\nexports() {\n")
            .and_then(|(_, rest)| rest.split_once("\n}\n"))
            .unwrap()
            .0;
        let dir = std::env::temp_dir().join(format!("uz-drive-env-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = || {
            let script = format!(
                "exports() {{\n{body}\n}}\nlines=$(exports \"$1\" /run/k) || exit 1\n\
                 unset KUBECONFIG\neval \"$lines\"\n\
                 printf '%s|' \"$HCLOUD_TOKEN\" \"${{KUBECONFIG-none}}\""
            );
            let out = std::process::Command::new("bash")
                .args(["-uc", &script, "bash"])
                .arg(&dir)
                .output()
                .unwrap();
            (
                String::from_utf8(out.stdout).unwrap(),
                String::from_utf8(out.stderr).unwrap(),
            )
        };
        let odd = "a'b $(echo no) \"c\"";
        std::fs::write(dir.join("env.HCLOUD_TOKEN"), format!("{odd}\n")).unwrap();
        std::fs::write(dir.join("env.not-a-name"), "s3cret").unwrap();
        let (without, said) = run();
        assert_eq!(without, format!("{odd}|none|"));
        assert!(said.contains("env.not-a-name") && !said.contains("s3cret"));
        std::fs::write(dir.join("kubeconfig"), "{}").unwrap();
        assert_eq!(run().0, format!("{odd}|/run/k|"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn with_a_workspace_zone_the_pod_runs_there_only() {
        let zoned = Spec {
            zoned: true,
            ..spec()
        };
        let m = manifests(&zoned, "");
        let pod = &m[1]["spec"]["template"]["spec"];
        assert_eq!(pod["nodeSelector"], json!({ZONE_LABEL: "workspace"}));
        assert_eq!(
            pod["tolerations"],
            json!([{"key": "uzcode.ai/zone", "operator": "Equal",
                    "value": "workspace", "effect": "NoExecute"}])
        );
        // The namespace is what lets the pod tolerate the zone.
        assert_eq!(
            namespace(None)["metadata"]["labels"]["uzcode.ai/zone"],
            "workspace"
        );
    }

    fn node(name: &str, addresses: &[&str], zone: Option<&str>, cp: bool) -> Node {
        let mut n = Node {
            name: name.into(),
            control_plane: cp,
            addresses: addresses.iter().map(|a| a.to_string()).collect(),
            pod_cidrs: vec!["10.42.0.0/24".into()],
            ..Node::default()
        };
        if let Some(zone) = zone {
            n.labels.insert(ZONE_LABEL.into(), zone.into());
            if zone != "worker" {
                n.taints.push(crate::kube::cluster::Taint {
                    key: ZONE_TAINT_KEY.into(),
                    value: Some(zone.into()),
                    effect: "NoExecute".into(),
                });
            }
        }
        n
    }

    fn core() -> Vec<Node> {
        vec![
            node("cp-1", &["2.31.0.145", "cp-1"], None, true),
            node(
                "ingress-1",
                &["188.245.20.249", "2a01:4f8::1"],
                Some("ingress"),
                false,
            ),
            node("worker-1", &["116.203.18.39"], Some("worker"), false),
            node("workspace-1", &["46.224.235.184"], Some("workspace"), false),
        ]
    }

    #[test]
    fn the_policy_denies_everything_in_and_the_cluster_out() {
        let p = network_policy(&core(), &edge_ports(None));
        assert_eq!(p["metadata"]["name"], POLICY);
        assert_eq!(p["metadata"]["namespace"], NAMESPACE);
        assert_eq!(p["spec"]["podSelector"], json!({}));
        assert_eq!(p["spec"]["policyTypes"], json!(["Ingress", "Egress"]));
        // Nothing comes in.
        assert!(p["spec"].get("ingress").is_none());
        let egress = p["spec"]["egress"].as_array().unwrap();

        // DNS to CoreDNS only.
        assert_eq!(
            egress[0]["to"][0]["podSelector"]["matchLabels"]["k8s-app"],
            "kube-dns"
        );
        assert_eq!(egress[0]["ports"].as_array().unwrap().len(), 2);

        // The internet, without the cluster, the metadata address or a node.
        let internet = &egress[1]["to"];
        assert_eq!(
            internet.as_array().unwrap().len(),
            1,
            "single stack: no ::/0"
        );
        assert_eq!(internet[0]["ipBlock"]["cidr"], "0.0.0.0/0");
        let except: Vec<&str> = internet[0]["ipBlock"]["except"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        for c in [
            "10.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "2.31.0.145/32",
            "188.245.20.249/32",
            "116.203.18.39/32",
            "46.224.235.184/32",
        ] {
            assert!(except.contains(&c), "{c} is not excepted: {except:?}");
        }
        assert!(egress[1].get("ports").is_none());

        // The Envoys on their own ports, and the ingress nodes on the public
        // ones: nothing else of the nodes.
        let envoys = &egress[2];
        assert_eq!(
            envoys["to"][0]["podSelector"]["matchLabels"][OWNING_CLASS],
            "uzcode"
        );
        assert_eq!(
            envoys["ports"],
            json!([{"protocol": "TCP", "port": 10080}, {"protocol": "TCP", "port": 10443}])
        );
        assert_eq!(
            egress[3]["to"],
            json!([{"ipBlock": {"cidr": "188.245.20.249/32"}}])
        );
        assert_eq!(
            egress[3]["ports"],
            json!([{"protocol": "TCP", "port": 80}, {"protocol": "TCP", "port": 443}])
        );
        assert_eq!(egress.len(), 4);
    }

    #[test]
    fn the_policy_follows_the_cluster() {
        // git over SSH on the edge.
        let p = network_policy(&core(), &edge_ports(Some(2222)));
        assert_eq!(p["spec"]["egress"][2]["ports"][2]["port"], 2222);
        assert_eq!(p["spec"]["egress"][3]["ports"][2]["port"], 2222);

        // Dual stack: the IPv6 internet too, without the nodes' addresses.
        let mut nodes = core();
        nodes[1].pod_cidrs.push("fd42::/64".into());
        let p = network_policy(&nodes, &edge_ports(None));
        let v6 = &p["spec"]["egress"][1]["to"][1]["ipBlock"];
        assert_eq!(v6["cidr"], "::/0");
        let except = v6["except"].as_array().unwrap();
        assert!(except.contains(&json!("fc00::/7")));
        assert!(except.contains(&json!("2a01:4f8::1/128")));

        // No ingress zone: the edge is on the workers, not on a zone's nodes.
        let nodes: Vec<Node> = core().into_iter().filter(|n| !n.ingress()).collect();
        let p = network_policy(&nodes, &edge_ports(None));
        assert_eq!(
            p["spec"]["egress"][3]["to"],
            json!([{"ipBlock": {"cidr": "116.203.18.39/32"}}])
        );
    }

    #[test]
    fn new_keys_restart_the_pod() {
        let a = manifests(&spec(), "ssh-ed25519 A\n");
        let b = manifests(&spec(), "ssh-ed25519 B\n");
        let fp = |m: &[Value]| m[1]["spec"]["template"]["metadata"]["annotations"].clone();
        assert_ne!(fp(&a), fp(&b));
    }

    #[test]
    fn reads_the_public_keys() {
        let dir = std::env::temp_dir().join(format!("uz-ws-keys-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".ssh")).unwrap();
        assert!(authorized_keys(&dir, &[]).is_err());
        std::fs::write(dir.join(".ssh/id_ed25519.pub"), "ssh-ed25519 AAAA ada\n\n").unwrap();
        std::fs::write(dir.join(".ssh/id_ed25519"), "private").unwrap();
        std::fs::write(dir.join(".ssh/._id_ed25519.pub"), [0u8, 5, 22, 7, 0xff]).unwrap();
        assert_eq!(
            authorized_keys(&dir, &[]).unwrap(),
            "ssh-ed25519 AAAA ada\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn users() {
        for good in ["hg", "evgnomon", "_ci", "a-b_1"] {
            assert!(check_user(good).is_ok(), "{good}");
        }
        for bad in ["", "root", "Hamed", "1a", "a.b", "-a", &"a".repeat(33)] {
            assert!(check_user(bad).is_err(), "{bad}");
        }
        let user = local_user(&std::env::temp_dir(), Some("hg".into())).unwrap();
        assert_eq!(user.name, "hg");
        assert!(local_user(&std::env::temp_dir(), Some("root".into())).is_err());
    }

    #[test]
    fn quotes_for_the_proxy_command() {
        assert_eq!(
            proxy_command("/usr/local/bin/uz-workspace", "cp-1", "ada"),
            "/usr/local/bin/uz-workspace proxy --context cp-1 ada"
        );
        assert_eq!(sh_quote("my ctx"), "'my ctx'");
        assert_eq!(sh_quote("it's"), r"'it'\''s'");
        let entry = ssh_config("ada", "hg", "uz-workspace proxy --context cp-1 ada");
        assert!(entry.starts_with("Host ada uz-ws-ada\n  HostName uz-ws-ada\n  User hg\n"));
        let text = settings("ada", "hg", "cp-1", "p");
        assert!(text.contains("ssh-remote+ada /home/hg"));
        assert_eq!(
            ssh_config_path(Path::new("/h"), "ada"),
            Path::new("/h/.ssh/config.d/uz-ws-ada.conf")
        );
        assert!(includes_config_d("# x\nInclude config.d/*\n"));
        assert!(includes_config_d("include ~/.ssh/config.d/*.conf"));
        assert!(!includes_config_d("Host a\n  HostName config.d/\n"));
    }

    #[test]
    fn lists_the_workspaces() {
        let list = json!({"items": [
            {"metadata": {"labels": {LABEL: "bob"}}, "spec": {"replicas": 0,
              "template": {"spec": {"containers": [{"image": "i"}]}}}, "status": {}},
            {"metadata": {"labels": {LABEL: "ada"}}, "spec": {"replicas": 1,
              "template": {"spec": {"containers": [{"image": "i"}]}}}, "status": {"readyReplicas": 1}},
            {"metadata": {"labels": {}}, "spec": {}},
        ]});
        let r = rows(&list);
        assert_eq!(r.len(), 2);
        assert_eq!(
            (r[0].name.as_str(), r[0].state.as_str()),
            ("ada", "running")
        );
        assert_eq!(r[1].state, "stopped");
    }
}
