// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! kubectl for the tools that look after what a role runs (`uz mail`,
//! `uz dns`), outside the configure engine: plain calls against a context,
//! and a `kubectl port-forward` to reach a server's API before, or without,
//! any public name for it.

use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

/// kubectl against `context`, returning its stdout.
pub async fn kubectl(context: &str, args: &[&str]) -> Result<String> {
    let out = Command::new("kubectl")
        .args(["--context", context])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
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

/// kubectl against `context` with `input` on its stdin, returning its
/// stdout.
pub async fn kubectl_stdin(context: &str, args: &[&str], input: &str) -> Result<String> {
    use tokio::io::AsyncWriteExt;
    let mut child = Command::new("kubectl")
        .args(["--context", context])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("running kubectl; is it installed?")?;
    let mut stdin = child.stdin.take().expect("stdin is piped");
    stdin.write_all(input.as_bytes()).await?;
    drop(stdin);
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!(
            "`kubectl {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// kubectl against `context`, returning its stdout as JSON.
pub async fn kubectl_json(context: &str, args: &[&str]) -> Result<Value> {
    let mut args = args.to_vec();
    args.extend(["-o", "json"]);
    Ok(serde_json::from_str(&kubectl(context, &args).await?)?)
}

/// A running `kubectl port-forward`; dropping it ends it.
pub struct Forward {
    /// `http://127.0.0.1:<local port>`.
    pub url: String,
    child: Child,
}

impl Forward {
    /// Why kubectl couldn't open a connection in the pod, when it says so
    /// within `wait`. It takes one on localhost before it knows.
    pub async fn refusal(mut self, wait: std::time::Duration) -> Option<String> {
        let mut lines = BufReader::new(self.child.stderr.take()?).lines();
        tokio::time::timeout(wait, async {
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some((_, why)) = line.split_once("an error occurred forwarding ") {
                    return Some(why.trim_matches(['"', ' ']).to_string());
                }
            }
            None
        })
        .await
        .ok()?
    }
}

/// Forwards a free local port to `port` of `target` (`svc/stalwart`,
/// `deployment/pdns-1`, ...) in `namespace`.
pub async fn port_forward(
    context: &str,
    namespace: &str,
    target: &str,
    port: u16,
) -> Result<Forward> {
    let mut child = Command::new("kubectl")
        .args([
            "--context",
            context,
            "-n",
            namespace,
            "port-forward",
            target,
        ])
        .arg(format!(":{port}"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("running kubectl port-forward; is kubectl installed?")?;
    let stdout = child.stdout.take().expect("stdout is piped");
    let mut lines = BufReader::new(stdout).lines();
    // "Forwarding from 127.0.0.1:41235 -> 8080"
    let local = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while let Some(line) = lines.next_line().await? {
            if let Some(addr) = line
                .strip_prefix("Forwarding from ")
                .and_then(|l| l.split_whitespace().next())
                .filter(|a| a.starts_with("127.0.0.1:"))
            {
                return Ok(addr.to_string());
            }
        }
        Err(anyhow!("kubectl port-forward ended"))
    })
    .await
    .map_err(|_| anyhow!("kubectl port-forward to {target} did not start in 30s"));
    let local = match local.and_then(|r| r) {
        Ok(local) => local,
        Err(err) => {
            let _ = child.start_kill();
            let out = child.wait_with_output().await?;
            bail!("{err:#}: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
    };
    // Keep reading so kubectl never blocks on a full pipe.
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    Ok(Forward {
        url: format!("http://{local}"),
        child,
    })
}

/// Copies the cluster registry's login (`registry/registry-auth`) into
/// `namespace`/`name`, as the `.dockerconfigjson` pods pull from `registry`
/// with, never echoing it.
pub async fn pull_secret(context: &str, namespace: &str, name: &str, registry: &str) -> Result<()> {
    use crate::kube::roles::registry::{AUTH_SECRET, NAMESPACE as REGISTRY_NAMESPACE};
    use base64::Engine;
    use serde_json::json;
    let b64 = &base64::engine::general_purpose::STANDARD;
    let field = |key: &'static str| async move {
        let out = kubectl(
            context,
            &[
                "-n",
                REGISTRY_NAMESPACE,
                "get",
                "secret",
                AUTH_SECRET,
                "--ignore-not-found",
                "-o",
                &format!("jsonpath={{.data.{key}}}"),
            ],
        )
        .await?;
        let value = b64
            .decode(out.trim())
            .context("reading the registry login")?;
        Ok::<_, anyhow::Error>(String::from_utf8_lossy(&value).into_owned())
    };
    let (user, password) = (field("username").await?, field("password").await?);
    if user.is_empty() || password.is_empty() {
        bail!(
            "{REGISTRY_NAMESPACE}/{AUTH_SECRET} has no login yet: run `uz kube sync -t registry` \
             first, or use an image the cluster can pull without a login"
        );
    }
    let auth = b64.encode(format!("{user}:{password}"));
    let config =
        json!({"auths": {registry: {"username": user, "password": password, "auth": auth}}});
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "kubernetes.io/dockerconfigjson",
        "metadata": {"name": name, "namespace": namespace},
        "stringData": {".dockerconfigjson": config.to_string()},
    });
    put_secret(context, namespace, name, &secret).await
}

/// Writes `secret` as `namespace`/`name` with `create` or `replace`, never
/// `apply`, which would keep a copy of it in the last-applied annotation.
pub async fn put_secret(context: &str, namespace: &str, name: &str, secret: &Value) -> Result<()> {
    let have = kubectl(
        context,
        &[
            "-n",
            namespace,
            "get",
            "secret",
            name,
            "--ignore-not-found",
            "-o",
            "name",
        ],
    )
    .await?;
    let verb = if have.trim().is_empty() {
        "create"
    } else {
        "replace"
    };
    kubectl_stdin(context, &[verb, "-f", "-"], &secret.to_string()).await?;
    Ok(())
}
