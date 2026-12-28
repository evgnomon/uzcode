// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz daemon publish`: gives a cluster a uzcoded build of its own, so a
//! change to uzcoded reaches its nodes without tagging a release (#132).
//!
//! It builds the checkout's uzcoded (static, musl) for each arch the
//! cluster's nodes run, and puts the builds and their SHA256SUMS on the
//! forge's package registry (Forgejo's generic packages on
//! git.clusterlean.com, where the releases are: anyone can download them,
//! only a token can upload), as a package version of their own:
//! `<git describe>-<first 12 of the x86_64 build's SHA-256>`, so every
//! build has its own and none is overwritten.
//!
//! Then it tells the cluster: the ConfigMap [`CONFIG`] in the groups'
//! namespace names the version, where its files are and their sums. New
//! nodes (the autoscaler's and `uz kube group add`'s) install that build,
//! checked against its sum in their user-data; without the ConfigMap they
//! install a release, as before. The same goes into the user config
//! (`~/.config/uzcode/kube/<context>/uzcoded.json`) first, so the cluster
//! never holds the only copy: `uz daemon publish apply` delivers it again.
//!
//! Running nodes keep what they run until `uz daemon install --group G`
//! rolls the cluster's build out to them, one at a time.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use endpoints::Endpoints;

use crate::error::{Context, Result};
use crate::install;
use crate::inventory;
use crate::kube_groups::NAMESPACE;

/// The ConfigMap (in [`NAMESPACE`]) naming the cluster's own build;
/// `uz::kube::join::PUBLISHED`, the same.
pub const CONFIG: &str = "uzcoded";

const USAGE: &str = "usage: uz daemon publish [--context CONTEXT] [--arch ARCH]...
       uz daemon publish apply [--context CONTEXT]
       uz daemon publish release [--context CONTEXT]

Give a cluster a uzcoded build of its own, without tagging a release.

  (no word)  build this checkout's uzcoded for each arch the cluster's
             nodes run (or each --arch: x86_64, aarch64), put the builds
             and their SHA256SUMS on the forge's package registry
             and a GitHub pre-release (a mirror off the
             cluster, so a node can be replaced while the forge is
             down), and have the cluster's new nodes install it,
             checked against its sum
  apply      deliver the build the user config names for the cluster
             again (~/.config/uzcode/kube/CONTEXT/uzcoded.json)
  release    go back to releases: new nodes install the latest one

  --context  the kubeconfig context [default: the current one]

The forge is the one of --uzcode-repo (UZ_UZCODE_REPO, or uzcode_repo under
uz: in config.yaml) and the mirror --uzcode-mirror (UZ_UZCODE_MIRROR,
uzcode_mirror), given before the command: uz --uzcode-repo URL daemon publish.

Uploading takes a Forgejo token for that forge with the
write:package scope: UZ_FORGEJO_TOKEN, else forgejo-cli's (fj auth login).
The mirror takes a GitHub token for its repository: UZ_GITHUB_TOKEN, else
the GitHub CLI's (gh auth login).
Nodes that are running keep their uzcoded; `uz daemon install --group G`
rolls the cluster's build out to a group's, one at a time.";

pub const SUMMARY: &str = "give a cluster's new nodes this checkout's uzcoded, without a release";

/// A build of uzcoded the cluster's new nodes install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Published {
    pub version: String,
    /// The URL `uzcoded-ARCH` and `SHA256SUMS` are under.
    pub base: String,
    /// `SHA256SUMS`: `<sum>  uzcoded-ARCH` lines.
    #[serde(rename = "SHA256SUMS")]
    pub sums: String,
    /// Other URLs holding the same files, off the cluster, space-separated:
    /// the forge may run in the very cluster a node is made for, on the
    /// node that just died, and then a replacement could never boot (#98).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mirrors: String,
}

impl Published {
    /// The build the cluster of `context` names, if it names one.
    pub fn read(context: Option<&str>) -> Result<Option<Published>> {
        let out = kubectl(
            context,
            &[
                "-n",
                NAMESPACE,
                "get",
                "configmap",
                CONFIG,
                "--ignore-not-found",
                "-o",
                "json",
            ],
            None,
        )?;
        if out.trim().is_empty() {
            return Ok(None);
        }
        let config: Value = serde_json::from_str(&out).ctx("parse the uzcoded ConfigMap")?;
        Ok(serde_json::from_value(config["data"].clone()).ok())
    }

    /// The sum of `uzcoded-ARCH`.
    pub fn sum(&self, arch: &str) -> Option<&str> {
        sum_of(&self.sums, &format!("uzcoded-{arch}"))
    }

    fn config(&self) -> Value {
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": CONFIG,
                "namespace": NAMESPACE,
                "labels": {"app.kubernetes.io/managed-by": "uz-daemon-publish"},
            },
            "data": serde_json::to_value(self).expect("plain strings"),
        })
    }
}

/// The sum `sums` (a SHA256SUMS) gives `file`.
pub fn sum_of<'a>(sums: &'a str, file: &str) -> Option<&'a str> {
    sums.lines().find_map(|l| {
        let (sum, name) = l.split_once(char::is_whitespace)?;
        (name.trim_start_matches([' ', '*']) == file).then_some(sum)
    })
}

/// SHA-256 as hex.
pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn run(args: &[String]) -> Result<()> {
    if args.first().is_some_and(|a| a == "--summary") {
        println!("{SUMMARY}");
        return Ok(());
    }
    if crate::flags::wants_help(args) || args.first().is_some_and(|a| a == "help") {
        println!("{USAGE}");
        return Ok(());
    }
    let mut context = None;
    let mut archs = Vec::new();
    let mut word = None;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let mut value = |flag: &str| {
            rest.next()
                .cloned()
                .ok_or_else(|| err!("{flag} needs a value\n{USAGE}"))
        };
        match arg.as_str() {
            "--context" => context = Some(value("--context")?),
            "--arch" => archs.push(value("--arch")?),
            a if a.starts_with("--context=") => context = Some(a["--context=".len()..].into()),
            a if a.starts_with("--arch=") => archs.push(a["--arch=".len()..].into()),
            "apply" | "release" if word.is_none() => word = Some(arg.clone()),
            _ => bail!("{USAGE}"),
        }
    }
    let context = match context {
        Some(c) => c,
        None => kubectl(None, &["config", "current-context"], None)?
            .trim()
            .to_string(),
    };
    let path = saved_path(&context)?;
    match word.as_deref() {
        Some("release") => {
            kubectl(
                Some(&context),
                &[
                    "-n",
                    NAMESPACE,
                    "delete",
                    "configmap",
                    CONFIG,
                    "--ignore-not-found",
                ],
                None,
            )?;
            if path.exists() {
                fs::remove_file(&path).with_ctx(|| format!("remove {}", path.display()))?;
            }
            println!("{context}: new nodes install the latest uzcoded release again");
            Ok(())
        }
        Some(_) => {
            let text = fs::read_to_string(&path).with_ctx(|| {
                format!(
                    "read {} (written by `uz daemon publish`; without it new nodes get releases)",
                    path.display()
                )
            })?;
            let build: Published =
                serde_json::from_str(&text).with_ctx(|| format!("parse {}", path.display()))?;
            deliver(&context, &build)
        }
        None => {
            let build = publish(&context, &archs)?;
            save(&path, &build)?;
            deliver(&context, &build)?;
            println!(
                "running nodes keep theirs: `uz daemon install --group G` rolls it out to a group"
            );
            Ok(())
        }
    }
}

/// Where the user config keeps the build of `context`.
fn saved_path(context: &str) -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| err!("HOME is not set"))?;
    let groups = crate::kube_groups::groups_path(Path::new(&home), context);
    Ok(groups.with_file_name("uzcoded.json"))
}

fn save(path: &Path, build: &Published) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_ctx(|| format!("create {}", dir.display()))?;
    }
    let text = serde_json::to_string_pretty(build).expect("plain strings") + "\n";
    fs::write(path, text).with_ctx(|| format!("write {}", path.display()))
}

/// Tell the cluster of `context` its new nodes install `build`.
fn deliver(context: &str, build: &Published) -> Result<()> {
    kubectl(
        Some(context),
        &["apply", "-f", "-"],
        Some(&build.config().to_string()),
    )
    .with_ctx(|| {
        format!(
            "write {NAMESPACE}/{CONFIG} (a cluster with no node groups yet has no {NAMESPACE}: \
             `uz kube group apply`)"
        )
    })?;
    println!("{context}: new nodes install uzcoded {}", build.version);
    Ok(())
}

/// Build uzcoded for `archs` (or the cluster's) and put it on the forge.
fn publish(context: &str, archs: &[String]) -> Result<Published> {
    let root = inventory::checkout().ok_or_else(|| {
        err!("publish builds this checkout's uzcoded: run it inside a uzcode checkout")
    })?;
    let mut archs = match archs {
        [] => cluster_archs(context)?,
        given => given.to_vec(),
    };
    archs.sort();
    archs.dedup();
    // x86_64 first: its sum names the version.
    archs.sort_by_key(|a| a != "x86_64");
    let mut files = Vec::new();
    for arch in &archs {
        let path = install::build_for(&root, arch)?;
        let bytes = fs::read(&path).with_ctx(|| format!("read {}", path.display()))?;
        files.push((format!("uzcoded-{arch}"), bytes));
    }
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{}  {name}\n", sha256(bytes)))
        .collect();
    let first = sha256(&files[0].1);
    let version = format!("{}-{}", describe(&root), &first[..12]);
    let ends = Endpoints::from_env()?;
    let forge = ends.repo.host();
    let base = format!("{}/{version}", ends.repo.packages("uzcoded"));
    files.push(("SHA256SUMS".into(), sums.clone().into_bytes()));

    let token = token(forge)?;
    crate::tls::install();
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(900))
        .build()
        .ctx("make an HTTP client")?;
    for (name, bytes) in files.iter().cloned() {
        let url = format!("{base}/{name}");
        println!("uploading {name} ({} MB)", bytes.len() / 1_000_000);
        let response = client
            .put(&url)
            .header("Authorization", format!("token {token}"))
            .body(bytes)
            .send()
            .with_ctx(|| format!("upload {url}"))?;
        match response.status().as_u16() {
            200..=299 => {}
            // The same build, put there before: its version holds its sum.
            409 => println!("{name} is there already"),
            401 | 403 => bail!(
                "upload {url}: {} (the token needs the write:package scope)",
                response.status()
            ),
            _ => bail!(
                "upload {url}: {}: {}",
                response.status(),
                response.text().unwrap_or_default().trim()
            ),
        }
    }
    let mirrors = match mirror(&client, &ends, &version, &files) {
        Ok(url) => url,
        Err(e) => {
            println!(
                "no mirror off the cluster ({e}): new nodes download uzcoded from {forge} only, \
                 so one can't replace the node running it"
            );
            String::new()
        }
    };
    Ok(Published {
        version,
        base,
        sums,
        mirrors,
    })
}

/// Put `files` on a GitHub pre-release of their own, `uzcoded-<version>`,
/// and give back the URL they are under. It's the mirror off the cluster:
/// the forge may be a pod of the cluster it serves builds to, so a node
/// dying with it would otherwise wait for itself (#98).
fn mirror(
    client: &reqwest::blocking::Client,
    ends: &Endpoints,
    version: &str,
    files: &[(String, Vec<u8>)],
) -> Result<String> {
    let token = github_token()?;
    let (repo, forge) = (&ends.mirror, ends.repo.host());
    let tag = format!("uzcoded-{version}");
    let api = format!("https://api.github.com/repos/{repo}/releases");
    let call = |r: reqwest::blocking::RequestBuilder| {
        r.header("Authorization", format!("Bearer {token}"))
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "uz-daemon-publish")
    };
    let made = call(client.post(&api))
        .json(&json!({
            "tag_name": tag,
            "name": format!("uzcoded {version}"),
            "body": format!(
                "A mirror of the uzcoded build `{version}` from `uz daemon publish`, \
                 for new nodes when {forge} is down."
            ),
            "prerelease": true,
        }))
        .send()
        .with_ctx(|| format!("make the {tag} release on GitHub"))?;
    let release: Value = match made.status().as_u16() {
        200..=299 => made.json().ctx("read GitHub's release")?,
        // Made before, by the same build.
        422 => call(client.get(format!("{api}/tags/{tag}")))
            .send()
            .and_then(|r| r.error_for_status())
            .with_ctx(|| format!("find the {tag} release on GitHub"))?
            .json()
            .ctx("read GitHub's release")?,
        _ => bail!(
            "make the {tag} release on GitHub: {}: {}",
            made.status(),
            made.text().unwrap_or_default().trim()
        ),
    };
    let id = release["id"]
        .as_u64()
        .ok_or_else(|| err!("GitHub's {tag} release has no id"))?;
    for (name, bytes) in files {
        println!("mirroring {name} on GitHub");
        let response = call(client.post(format!(
            "https://uploads.github.com/repos/{repo}/releases/{id}/assets?name={name}"
        )))
        .header("Content-Type", "application/octet-stream")
        .body(bytes.clone())
        .send()
        .with_ctx(|| format!("upload {name} to GitHub"))?;
        match response.status().as_u16() {
            200..=299 => {}
            422 => println!("{name} is there already"),
            _ => bail!(
                "upload {name} to GitHub: {}: {}",
                response.status(),
                response.text().unwrap_or_default().trim()
            ),
        }
    }
    Ok(format!("https://github.com/{repo}/releases/download/{tag}"))
}

/// A GitHub token: `UZ_GITHUB_TOKEN`, else the GitHub CLI's.
fn github_token() -> Result<String> {
    if let Some(t) = std::env::var("UZ_GITHUB_TOKEN")
        .ok()
        .filter(|t| !t.is_empty())
    {
        return Ok(t);
    }
    Command::new("gh")
        .args(["auth", "token", "--hostname", "github.com"])
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| err!("no GitHub token: set UZ_GITHUB_TOKEN, or log the GitHub CLI in"))
}

/// The archs (`uname -m`'s names) the nodes of `context` run.
fn cluster_archs(context: &str) -> Result<Vec<String>> {
    let out = kubectl(Some(context), &["get", "nodes", "-o", "json"], None)?;
    let nodes: Value = serde_json::from_str(&out).ctx("parse the cluster's nodes")?;
    let mut archs: Vec<String> = nodes["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n["metadata"]["labels"]["kubernetes.io/arch"].as_str())
        .map(arch_of)
        .collect();
    if archs.is_empty() {
        archs.push("x86_64".into());
    }
    Ok(archs)
}

/// `uname -m`'s name for a Kubernetes arch.
pub fn arch_of(kube_arch: &str) -> String {
    match kube_arch {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        other => other,
    }
    .to_string()
}

/// `git describe` of the checkout at `root`, without the `v`, `-dirty`
/// with changes not committed.
fn describe(root: &Path) -> String {
    Command::new("git")
        .args(["describe", "--tags", "--match", "v*", "--dirty"])
        .current_dir(root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .map(|v| v.strip_prefix('v').map(str::to_string).unwrap_or(v))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "build".into())
}

/// A Forgejo token for `forge`: `UZ_FORGEJO_TOKEN`, else forgejo-cli's.
fn token(forge: &str) -> Result<String> {
    if let Some(t) = std::env::var("UZ_FORGEJO_TOKEN")
        .ok()
        .filter(|t| !t.is_empty())
    {
        return Ok(t);
    }
    let data = std::env::var_os("XDG_DATA_HOME")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .ok_or_else(|| err!("HOME is not set"))?;
    let keys = fs::read_to_string(data.join("forgejo-cli/keys.json")).unwrap_or_default();
    let keys: Value = serde_json::from_str(&keys).unwrap_or_default();
    keys["hosts"][forge]["token"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| {
            err!("no Forgejo token for {forge}: set UZ_FORGEJO_TOKEN, or log forgejo-cli in")
        })
}

/// Run kubectl (on `context`), with `input` on its stdin.
pub(crate) fn kubectl(context: Option<&str>, args: &[&str], input: Option<&str>) -> Result<String> {
    let mut cmd = Command::new("kubectl");
    if let Some(c) = context {
        cmd.args(["--context", c]);
    }
    let mut child = cmd
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ctx("run kubectl")?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin.write_all(text.as_bytes()).ctx("write to kubectl")?;
    }
    let out = child.wait_with_output().ctx("run kubectl")?;
    if !out.status.success() {
        bail!(
            "kubectl {}: {}",
            args.first().copied().unwrap_or_default(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_config_is_what_uz_reads() {
        let build = Published {
            version: "0.4.8-3-gabc-1dcb14f25916".into(),
            base: "https://git.example.com/api/packages/uzcode/generic/uzcoded/0.4.8-3-gabc-1dcb14f25916".into(),
            sums: "1dcb  uzcoded-x86_64\nee  uzcoded-aarch64\n".into(),
            mirrors: "https://github.com/evgnomon/uzcode/releases/download/uzcoded-0.4.8-3-gabc-1dcb14f25916".into(),
        };
        let config = build.config();
        assert_eq!(config["metadata"]["name"], "uzcoded");
        assert_eq!(config["metadata"]["namespace"], "uz-autoscaler");
        // uz::kube::join::Release::published reads these keys.
        assert_eq!(config["data"]["version"], "0.4.8-3-gabc-1dcb14f25916");
        assert!(
            config["data"]["base"]
                .as_str()
                .unwrap()
                .starts_with("https://")
        );
        assert!(
            config["data"]["mirrors"]
                .as_str()
                .unwrap()
                .starts_with("https://github.com/")
        );
        assert_eq!(build.sum("aarch64"), Some("ee"));
        assert_eq!(build.sum("riscv64"), None);
        let back: Published = serde_json::from_value(config["data"].clone()).unwrap();
        assert_eq!(back, build);
        assert_eq!(arch_of("amd64"), "x86_64");
    }
}
