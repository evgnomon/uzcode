// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-kube-volume`: `uz kube volume`, moving a volume's data to another
//! location or provider (#106), see [`uz::kube::volume`].

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::process::{ExitCode, Stdio};
use std::time::{Duration, Instant};
use tokio::process::Command as Process;
use uz::kube::cluster::current_context;
use uz::kube::remote::{kubectl, kubectl_stdin};
use uz::kube::volume::{
    self, CLAIM_ANNOTATION, COPY_LABEL, Copy, MOVE_OF, MOVED_AT, MOVED_FROM, MOVED_TO,
    POLICY_ANNOTATION, REPLICAS_ANNOTATION, RunAs, SINCE_ANNOTATION, Workload, seconds,
};

/// Volumes, and moving their data to another location or provider.
///
/// A volume is bound to its place: a Hetzner Volume attaches only in its
/// location, an UpCloud storage only in its zone. So when an app has to
/// leave a place (its group rotates to another location or provider, or
/// you leave a data center for good), its data is copied, not its disk.
/// The autoscaler never does this on its own: rotation names this command
/// when a node's volumes keep it where it is.
#[derive(Parser)]
#[command(name = "uz kube volume", bin_name = "uz kube volume", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The kubeconfig context [default: the current one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT", global = true)]
    context: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Each claim with its volume: size, class, where it is and what
    /// runs on it; then the old volumes moves kept, and moves not
    /// finished.
    Ls,
    /// Move a claim's data to LOCATION (the provider follows from it):
    /// a new volume there, copied while the app runs, then the app is
    /// stopped, what changed is copied, the claim's name goes to the new
    /// volume and the app starts again. The app is down only for the last
    /// copy and its restart, said at the end. Refused when the app can't
    /// be stopped (more than one writer). The old volume is kept until
    /// `--purge`. Cut short, the same command carries on where it was.
    Move {
        /// The claim, as NAMESPACE/CLAIM.
        claim: String,
        /// Where its data goes: a location a storage class puts volumes
        /// in, like fsn1.
        #[arg(long, value_name = "LOCATION", required_unless_present = "purge")]
        to: Option<String>,
        /// Delete what earlier moves of the claim kept: its old volumes,
        /// and the copy of a move not finished.
        #[arg(long, conflicts_with = "to")]
        purge: bool,
        /// Say what would be done, touching nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

const EXAMPLES: &str = "\
Examples:
  uz kube volume                                  every claim, where it is, what uses it
  uz kube volume move forgejo/forgejo-data --to fsn1 --dry-run
  uz kube volume move forgejo/forgejo-data --to fsn1
  uz kube volume move forgejo/forgejo-data --purge    delete the old volume it kept";

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("Volumes, and moving their data to another location or provider");
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new()
        .map_err(Into::into)
        .and_then(|rt| rt.block_on(run(cli)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz kube volume: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let k = Kube {
        context: cli.context.map_or_else(current_context, Ok)?,
    };
    match cli.command.unwrap_or(Command::Ls) {
        Command::Ls => ls(&k).await,
        Command::Move {
            claim,
            to,
            purge,
            dry_run,
        } => {
            let (ns, name) = claim
                .split_once('/')
                .filter(|(ns, name)| !ns.is_empty() && !name.is_empty())
                .ok_or_else(|| anyhow!("name the claim as NAMESPACE/CLAIM, not {claim}"))?;
            match to {
                Some(to) if !purge => move_claim(&k, ns, name, &to, dry_run).await,
                _ => purge_claim(&k, ns, name, dry_run).await,
            }
        }
    }
}

/// kubectl against one context.
struct Kube {
    context: String,
}

impl Kube {
    async fn run(&self, args: &[&str]) -> Result<String> {
        kubectl(&self.context, args).await
    }

    /// One object, `None` when there's no such.
    async fn get(&self, args: &[&str]) -> Result<Option<Value>> {
        let mut args = args.to_vec();
        args.extend(["--ignore-not-found", "-o", "json"]);
        let out = self.run(&args).await?;
        if out.trim().is_empty() {
            return Ok(None);
        }
        Ok(Some(
            serde_json::from_str(&out).context("parsing kubectl's output")?,
        ))
    }

    async fn items(&self, args: &[&str]) -> Result<Vec<Value>> {
        Ok(self
            .get(args)
            .await?
            .and_then(|v| v["items"].as_array().cloned())
            .unwrap_or_default())
    }

    async fn apply(&self, obj: &Value) -> Result<()> {
        kubectl_stdin(&self.context, &["apply", "-f", "-"], &obj.to_string()).await?;
        Ok(())
    }

    async fn create(&self, obj: &Value) -> Result<()> {
        kubectl_stdin(&self.context, &["create", "-f", "-"], &obj.to_string()).await?;
        Ok(())
    }

    async fn patch(&self, ns: Option<&str>, what: &str, patch: &Value) -> Result<()> {
        let patch = patch.to_string();
        let mut args = Vec::new();
        if let Some(ns) = ns {
            args.extend(["-n", ns]);
        }
        args.extend(["patch", what, "--type", "merge", "-p", &patch]);
        self.run(&args).await?;
        Ok(())
    }

    /// Waits for `check` on the object to say yes, up to `limit`.
    async fn wait(
        &self,
        args: &[&str],
        limit: Duration,
        what: &str,
        check: impl Fn(Option<&Value>) -> bool,
    ) -> Result<()> {
        let start = Instant::now();
        loop {
            let got = self.get(args).await?;
            if check(got.as_ref()) {
                return Ok(());
            }
            if start.elapsed() > limit {
                bail!("{what} wasn't so after {}", seconds(limit.as_secs()));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

fn name(v: &Value) -> &str {
    v["metadata"]["name"].as_str().unwrap_or_default()
}

fn annotation<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v["metadata"]["annotations"][key].as_str()
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Where a volume is, for people: `nbg1`, `host cp-3`, or `anywhere`.
fn where_is(pv: &Value) -> String {
    if let Some((_, place)) = volume::place_of(pv) {
        return place;
    }
    if volume::local(pv) {
        let host = pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"][0]
            ["matchExpressions"][0]["values"][0]
            .as_str()
            .unwrap_or("?");
        return format!("host {host}");
    }
    "anywhere".into()
}

fn password() -> Result<String> {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).map_err(|e| anyhow!("reading random bytes: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// The volumes moves left: kept old ones, and new ones whose claim isn't
/// made again yet (a move cut short), of `id` (`namespace/claim`).
async fn left_by_moves(k: &Kube, id: &str) -> Result<(Vec<Value>, Vec<Value>)> {
    let pvs = k.items(&["get", "pv"]).await?;
    let ours = |pv: &&Value| annotation(pv, MOVE_OF) == Some(id);
    let kept = pvs
        .iter()
        .filter(ours)
        .filter(|pv| annotation(pv, MOVED_TO).is_some() && pv["status"]["phase"] != "Bound")
        .cloned()
        .collect();
    let pending = pvs
        .iter()
        .filter(ours)
        .filter(|pv| annotation(pv, CLAIM_ANNOTATION).is_some())
        .cloned()
        .collect();
    Ok((kept, pending))
}

async fn ls(k: &Kube) -> Result<()> {
    let pvcs = k.items(&["get", "pvc", "-A"]).await?;
    let pvs = k.items(&["get", "pv"]).await?;
    let pods = k.items(&["get", "pods", "-A"]).await?;
    println!("{}: claims and where their volumes are", k.context);
    for c in &pvcs {
        let ns = c["metadata"]["namespace"].as_str().unwrap_or_default();
        let claim = name(c);
        let pv = c["spec"]["volumeName"]
            .as_str()
            .and_then(|v| pvs.iter().find(|p| name(p) == v));
        let (size, place) = match pv {
            Some(pv) => (
                pv["spec"]["capacity"]["storage"].as_str().unwrap_or("?"),
                where_is(pv),
            ),
            None => (
                c["spec"]["resources"]["requests"]["storage"]
                    .as_str()
                    .unwrap_or("?"),
                c["status"]["phase"].as_str().unwrap_or("?").to_lowercase(),
            ),
        };
        let used: Vec<String> = pods
            .iter()
            .filter(|p| p["metadata"]["namespace"] == ns)
            .filter(|p| !matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed")))
            .filter(|p| {
                p["spec"]["volumes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|v| v["persistentVolumeClaim"]["claimName"] == claim)
            })
            .map(|p| {
                format!(
                    "{} on {}",
                    name(p),
                    p["spec"]["nodeName"].as_str().unwrap_or("no node yet")
                )
            })
            .collect();
        let class = c["spec"]["storageClassName"].as_str().unwrap_or("-");
        let used = if used.is_empty() {
            "unused".to_string()
        } else {
            used.join(", ")
        };
        let moving = if c["metadata"]["labels"][COPY_LABEL].is_string() {
            "  (the copy of a move)"
        } else {
            ""
        };
        println!("  {ns}/{claim}  {size}  {class}  {place}  {used}{moving}");
    }
    let kept: Vec<&Value> = pvs
        .iter()
        .filter(|pv| annotation(pv, MOVED_TO).is_some() && pv["status"]["phase"] != "Bound")
        .collect();
    if !kept.is_empty() {
        println!(
            "Old volumes kept by moves (`uz kube volume move NAMESPACE/CLAIM --purge` deletes them):"
        );
        for pv in kept {
            println!(
                "  {}  {}  {}  of {}, moved to {} at {}",
                name(pv),
                pv["spec"]["capacity"]["storage"].as_str().unwrap_or("?"),
                where_is(pv),
                annotation(pv, MOVE_OF).unwrap_or("?"),
                annotation(pv, MOVED_TO).unwrap_or("?"),
                annotation(pv, MOVED_AT).unwrap_or("?"),
            );
        }
    }
    for pv in pvs
        .iter()
        .filter(|pv| annotation(pv, CLAIM_ANNOTATION).is_some())
    {
        let of = annotation(pv, MOVE_OF).unwrap_or("?");
        println!(
            "A move of {of} was cut short after its last copy: `uz kube volume move {of} --to {}` finishes it",
            where_is(pv)
        );
    }
    Ok(())
}

/// The workload writing to the claim, or why it can't be stopped.
async fn writer_of(k: &Kube, ns: &str, claim: &str) -> Result<(Option<Workload>, Vec<Value>)> {
    let deployments = k.items(&["-n", ns, "get", "deployments"]).await?;
    let statefulsets = k.items(&["-n", ns, "get", "statefulsets"]).await?;
    let replicasets = k.items(&["-n", ns, "get", "replicasets"]).await?;
    let pods = k.items(&["-n", ns, "get", "pods"]).await?;
    let w = volume::writer(claim, &deployments, &statefulsets, &replicasets, &pods)
        .map_err(|e| anyhow!("can't move {ns}/{claim}: {e}"))?;
    let using = pods
        .into_iter()
        .filter(|p| !matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed")))
        .filter(|p| p["metadata"]["labels"][COPY_LABEL].is_null())
        .filter(|p| {
            p["spec"]["volumes"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|v| v["persistentVolumeClaim"]["claimName"] == claim)
        })
        .collect();
    Ok((w, using))
}

async fn move_claim(k: &Kube, ns: &str, claim: &str, to: &str, dry_run: bool) -> Result<()> {
    let id = format!("{ns}/{claim}");
    let (_, pending) = left_by_moves(k, &id).await?;
    if let Some(pv) = pending.first() {
        let (w, _) = writer_of(k, ns, claim).await?;
        if w.as_ref().is_some_and(|w| w.replicas > 0) {
            bail!(
                "a move of {id} to {} was cut short after its last copy, and {} runs again \
                 since, so that copy is out of date: `--purge` drops it, then move again",
                name(pv),
                w.map(|w| w.id()).unwrap_or_default()
            );
        }
        println!("A move of {id} was cut short after its last copy: finishing it");
        if dry_run {
            return Ok(());
        }
        return finish(k, ns, claim, name(pv), w.as_ref(), None).await;
    }
    let old_claim = k
        .get(&["-n", ns, "get", "pvc", claim])
        .await?
        .ok_or_else(|| anyhow!("there's no claim {id}"))?;
    if old_claim["status"]["phase"] != "Bound" {
        bail!(
            "{id} is {}, not Bound: there's no data to move yet",
            old_claim["status"]["phase"].as_str().unwrap_or("unknown")
        );
    }
    let old_pv_name = old_claim["spec"]["volumeName"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let old_pv = k
        .get(&["get", "pv", &old_pv_name])
        .await?
        .ok_or_else(|| anyhow!("{id}'s volume {old_pv_name} is gone"))?;
    let from = where_is(&old_pv);
    if from == to {
        bail!("{id} is in {to} already");
    }
    let classes = k.items(&["get", "storageclass"]).await?;
    let provisioner = old_pv["spec"]["csi"]["driver"].as_str().unwrap_or_default();
    let class = volume::class_for(&classes, to, provisioner).ok_or_else(|| {
        anyhow!(
            "no storage class puts volumes in {to}; they go in {}. A location gets its class \
             (hcloud-volumes-{to} for Hetzner) from `uz kube sync` once the cluster has a node \
             there",
            volume::known_places(&classes).join(", ")
        )
    })?;
    let class_name = name(class).to_string();
    let (workload, using) = writer_of(k, ns, claim).await?;
    let nodes = k.items(&["get", "nodes"]).await?;
    let empty = json!({});
    let spec = workload.as_ref().map(|w| &w.spec).unwrap_or(&empty);
    if !nodes
        .iter()
        .any(|n| volume::node_in_class(n, class) && volume::runs_on(spec, n))
    {
        let what = workload
            .as_ref()
            .map(|w| w.id())
            .unwrap_or_else(|| "a pod".into());
        bail!(
            "no Ready node in {to} can run {what} (its node selector, affinity and \
             tolerations), so its data would have nowhere to be used: add a node there to its \
             group first (`uz kube group add GROUP --location {to}`)"
        );
    }
    let namespace = k
        .get(&["get", "namespace", ns])
        .await?
        .ok_or_else(|| anyhow!("there's no namespace {ns}"))?;
    let run_as = RunAs::of(&namespace, workload.as_ref().map(|w| &w.spec))
        .map_err(|e| anyhow!("can't move {id}: {e}"))?;
    let app_node = using
        .iter()
        .find_map(|p| p["spec"]["nodeName"].as_str())
        .map(str::to_string);
    let size = old_pv["spec"]["capacity"]["storage"]
        .as_str()
        .or(old_claim["spec"]["resources"]["requests"]["storage"].as_str())
        .unwrap_or("10Gi")
        .to_string();
    let temp = volume::temp_claim(claim, to);
    let user = match workload.as_ref() {
        Some(w) if w.stopped_by_move() => format!("{} (stopped by a move before)", w.id()),
        Some(w) if w.replicas == 0 => format!("{} (stopped)", w.id()),
        Some(w) => format!(
            "{} on {}",
            w.id(),
            app_node.as_deref().unwrap_or("no node yet")
        ),
        None => "nothing".into(),
    };
    println!("{id}: {size} on {old_pv_name} in {from}, used by {user}");
    println!("  to {to}: a new claim {ns}/{temp} in {class_name}");
    if dry_run {
        println!(
            "  copied while it runs, then stopped for the last copy and started on the new \
             volume; {old_pv_name} is kept until --purge"
        );
        return Ok(());
    }

    // The old volume outlives its claim.
    if old_pv["spec"]["persistentVolumeReclaimPolicy"] != "Retain" {
        k.patch(
            None,
            &format!("pv/{old_pv_name}"),
            &json!({"spec": {"persistentVolumeReclaimPolicy": "Retain"}}),
        )
        .await?;
    }
    match k.get(&["-n", ns, "get", "pvc", &temp]).await? {
        Some(t) if t["spec"]["storageClassName"] == class_name.as_str() => {
            println!("  carrying on with the copy in {temp} from before");
        }
        Some(t) => bail!(
            "{ns}/{temp} is there already, in class {}, not {class_name}: it isn't a move's \
             copy to carry on with",
            t["spec"]["storageClassName"].as_str().unwrap_or("none")
        ),
        None => {
            k.create(&volume::new_claim(
                ns,
                claim,
                to,
                &class_name,
                &old_claim,
                &size,
            ))
            .await?;
        }
    }
    let copy = Copy {
        namespace: ns,
        claim,
        to_claim: &temp,
        run_as,
        spec: workload.as_ref().map(|w| &w.spec),
        node: app_node.as_deref(),
    };
    clean_copy(k, ns, claim).await?;
    let result = copy_and_switch(
        k,
        &copy,
        &old_claim,
        &old_pv_name,
        workload.as_ref(),
        &using,
    )
    .await;
    match result {
        Ok(()) => Ok(()),
        Err(Failure::Before(err)) => {
            let _ = clean_copy(k, ns, claim).await;
            let mut said = format!("{err:#}");
            if let Some(w) = workload.as_ref().filter(|w| w.replicas > 0) {
                match start_again(k, ns, w).await {
                    Ok(()) => said.push_str(&format!("\n{} runs again on {old_pv_name}", w.id())),
                    Err(e) => {
                        said.push_str(&format!("\nand starting {} again failed: {e:#}", w.id()))
                    }
                }
            }
            bail!(
                "{said}\nthe copy so far is kept in {ns}/{temp}: the same command carries on \
                 from it, `--purge` drops it"
            )
        }
        Err(Failure::After(err)) => bail!(
            "{err:#}\nthe data is all in the new volume, and the claim is being handed to it: \
             run the same command again to finish"
        ),
    }
}

/// Where a move failed: before the old claim went (the app can start
/// again on it), or after (the move has to be finished).
enum Failure {
    Before(anyhow::Error),
    After(anyhow::Error),
}

fn before<T>(r: Result<T>) -> Result<T, Failure> {
    r.map_err(Failure::Before)
}

/// Deletes the copy pods, Secret and NetworkPolicy of a move of `claim`.
async fn clean_copy(k: &Kube, ns: &str, claim: &str) -> Result<()> {
    let selector = format!("{COPY_LABEL}={}", volume::label_value(claim));
    k.run(&[
        "-n",
        ns,
        "delete",
        "pod,secret,networkpolicy",
        "-l",
        &selector,
        "--ignore-not-found",
        "--wait=true",
        "--timeout=2m",
    ])
    .await?;
    Ok(())
}

/// Waits for a pod to be Ready, saying why not when it isn't in time.
async fn ready(k: &Kube, ns: &str, pod: &str, limit: Duration) -> Result<Value> {
    let start = Instant::now();
    loop {
        let got = k.get(&["-n", ns, "get", "pod", pod]).await?;
        if let Some(p) = &got {
            let is_ready = p["status"]["conditions"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|c| c["type"] == "Ready" && c["status"] == "True");
            if is_ready {
                return Ok(p.clone());
            }
            if matches!(p["status"]["phase"].as_str(), Some("Failed" | "Succeeded")) {
                let logs = k
                    .run(&["-n", ns, "logs", pod, "--tail=20"])
                    .await
                    .unwrap_or_default();
                bail!("{pod} ended before it was ready:\n{logs}");
            }
        }
        if start.elapsed() > limit {
            let events = k
                .run(&[
                    "-n",
                    ns,
                    "get",
                    "events",
                    "--field-selector",
                    &format!("involvedObject.name={pod}"),
                    "-o",
                    "custom-columns=REASON:.reason,MESSAGE:.message",
                    "--no-headers",
                ])
                .await
                .unwrap_or_default();
            bail!(
                "{pod} wasn't ready after {}:\n{}",
                seconds(limit.as_secs()),
                events.trim()
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Runs `args` in one of the copy pods (`from` or `to`), returning its
/// exit code, stdout and stderr.
async fn exec(
    k: &Kube,
    copy: &Copy<'_>,
    side: &str,
    args: &[String],
) -> Result<(i32, String, String)> {
    let pod = volume::copy_name(copy.claim, side);
    let mut cmd = Process::new("kubectl");
    cmd.args([
        "--context",
        &k.context,
        "-n",
        copy.namespace,
        "exec",
        &pod,
        "--",
    ])
    .args(args)
    .stdin(Stdio::null());
    let out = cmd.output().await.context("running kubectl exec")?;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// When the first copy into the temporary claim began, by the serving
/// pod's clock: marked on the claim before its first pass.
async fn copy_since(k: &Kube, copy: &Copy<'_>) -> Result<u64> {
    let temp = k
        .get(&["-n", copy.namespace, "get", "pvc", copy.to_claim])
        .await?
        .ok_or_else(|| anyhow!("{}/{} is gone", copy.namespace, copy.to_claim))?;
    if let Some(since) = annotation(&temp, SINCE_ANNOTATION).and_then(|s| s.parse().ok()) {
        return Ok(since);
    }
    let (code, out, err) = exec(k, copy, "from", &["date".into(), "+%s".into()]).await?;
    let since: u64 = out
        .trim()
        .parse()
        .map_err(|_| anyhow!("reading the serving pod's clock ({code}): {}", err.trim()))?;
    k.patch(
        Some(copy.namespace),
        &format!("pvc/{}", copy.to_claim),
        &json!({"metadata": {"annotations": {SINCE_ANNOTATION: since.to_string()}}}),
    )
    .await?;
    Ok(since)
}

/// The files changed since the first copy began, compared by content.
async fn recheck(k: &Kube, copy: &Copy<'_>, ip: &str, since: u64) -> Result<String> {
    let (_, now, _) = exec(k, copy, "from", &["date".into(), "+%s".into()]).await?;
    let now: u64 = now.trim().parse().unwrap_or(since);
    // A minute on either side, for the nodes' clocks.
    let minutes = now.saturating_sub(since) / 60 + 2;
    let script = volume::recheck_script(copy.run_as, ip, minutes);
    let (code, out, err) = exec(k, copy, "to", &["sh".into(), "-c".into(), script]).await?;
    if code != 0 {
        bail!(
            "comparing the files changed during the copy failed (rsync {code}): {}",
            err.trim()
        );
    }
    Ok(volume::stats(&out))
}

/// One rsync pass in the pulling pod; `vanished_ok` takes rsync's "some
/// files vanished" (24), which a copy of a running app has.
async fn pass(k: &Kube, copy: &Copy<'_>, ip: &str, vanished_ok: bool) -> Result<String> {
    let pod = volume::copy_name(copy.claim, "to");
    let args = volume::rsync_args(copy.run_as, ip);
    let mut cmd = Process::new("kubectl");
    cmd.args([
        "--context",
        &k.context,
        "-n",
        copy.namespace,
        "exec",
        &pod,
        "--",
    ])
    .args(&args)
    .stdin(Stdio::null());
    let out = cmd.output().await.context("running kubectl exec")?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let code = out.status.code().unwrap_or(-1);
    if code == 0 || (vanished_ok && code == 24) {
        return Ok(volume::stats(&stdout));
    }
    bail!(
        "the copy failed (rsync {code}): {}",
        String::from_utf8_lossy(&out.stderr).trim()
    )
}

/// One pass, tried again once: a pass carries on from the last.
async fn pass_again(k: &Kube, copy: &Copy<'_>, ip: &str, vanished_ok: bool) -> Result<String> {
    match pass(k, copy, ip, vanished_ok).await {
        Ok(s) => Ok(s),
        Err(e) => {
            println!("  {e:#}; once more");
            pass(k, copy, ip, vanished_ok).await
        }
    }
}

async fn copy_and_switch(
    k: &Kube,
    copy: &Copy<'_>,
    old_claim: &Value,
    old_pv: &str,
    workload: Option<&Workload>,
    using: &[Value],
) -> Result<(), Failure> {
    let ns = copy.namespace;
    let claim = copy.claim;
    let id = format!("{ns}/{claim}");
    before(k.apply(&copy.secret(&before(password())?)).await)?;
    before(k.apply(&copy.network_policy()).await)?;
    before(k.apply(&copy.source()).await)?;
    before(k.apply(&copy.target()).await)?;
    let limit = Duration::from_secs(5 * 60);
    let source = before(ready(k, ns, &volume::copy_name(claim, "from"), limit).await)?;
    before(ready(k, ns, &volume::copy_name(claim, "to"), limit).await)?;
    let ip = source["status"]["podIP"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let since = before(copy_since(k, copy).await)?;
    let running = workload.is_some_and(|w| w.replicas > 0) || !using.is_empty();
    if running {
        // Copy while it runs, until a pass is short: the last one, with
        // the app stopped, takes about as long.
        for round in 1..=4 {
            let start = Instant::now();
            let stats = before(pass_again(k, copy, &ip, true).await)?;
            let took = start.elapsed().as_secs();
            println!(
                "  copied while it runs, pass {round}: {stats} in {}",
                seconds(took)
            );
            if took < 20 {
                break;
            }
        }
    }
    let mut gap = Gap::new();
    if let Some(w) = workload.filter(|w| w.replicas > 0) {
        println!("  stopping {} for the last copy", w.id());
        before(
            k.patch(
                Some(ns),
                &w.id(),
                &json!({"metadata": {"annotations": {REPLICAS_ANNOTATION: w.replicas.to_string()}}}),
            )
            .await,
        )?;
        before(
            k.run(&["-n", ns, "scale", &w.id(), "--replicas=0"])
                .await
                .map(drop),
        )?;
    }
    // Every writer gone (not the copy pods).
    let pods: Vec<String> = using.iter().map(|p| name(p).to_string()).collect();
    for pod in &pods {
        before(
            k.wait(
                &["-n", ns, "get", "pod", pod],
                Duration::from_secs(5 * 60),
                &format!("{pod} stopped"),
                |p| p.is_none(),
            )
            .await,
        )?;
    }
    gap.part("stopping");
    let start = Instant::now();
    let stats = before(pass_again(k, copy, &ip, false).await)?;
    let checked = before(recheck(k, copy, &ip, since).await)?;
    let last = start.elapsed().as_secs();
    gap.part("the last copy");
    println!(
        "  the last copy: {stats}; checked by content: {checked}; in {}",
        seconds(last)
    );

    // Hand the claim's name to the new volume.
    let temp = copy.to_claim;
    let new_pv = before(k.get(&["-n", ns, "get", "pvc", temp]).await.and_then(|t| {
        t.and_then(|t| t["spec"]["volumeName"].as_str().map(str::to_string))
            .ok_or_else(|| anyhow!("{ns}/{temp} has no volume"))
    }))?;
    let pv = before(
        k.get(&["get", "pv", &new_pv])
            .await
            .and_then(|p| p.ok_or_else(|| anyhow!("{new_pv} is gone"))),
    )?;
    let policy = pv["spec"]["persistentVolumeReclaimPolicy"]
        .as_str()
        .unwrap_or("Delete")
        .to_string();
    let at = now();
    let again = volume::claim_again(old_claim, &new_pv);
    before(
        k.patch(
            None,
            &format!("pv/{old_pv}"),
            &json!({"metadata": {"annotations": {MOVE_OF: id, MOVED_TO: new_pv, MOVED_AT: at}},
                    "spec": {"persistentVolumeReclaimPolicy": "Retain"}}),
        )
        .await,
    )?;
    before(
        k.patch(
            None,
            &format!("pv/{new_pv}"),
            &json!({"metadata": {"annotations": {
                        MOVE_OF: id, MOVED_FROM: old_pv, MOVED_AT: at,
                        CLAIM_ANNOTATION: again.to_string(), POLICY_ANNOTATION: policy}},
                    "spec": {"persistentVolumeReclaimPolicy": "Retain"}}),
        )
        .await,
    )?;
    before(clean_copy(k, ns, claim).await)?;
    finish(k, ns, claim, &new_pv, workload, Some(gap))
        .await
        .map_err(Failure::After)
}

/// When the app went down for the last copy, and what each part of the
/// gap took.
struct Gap {
    down: Instant,
    mark: Instant,
    parts: Vec<(&'static str, u64)>,
}

impl Gap {
    fn new() -> Gap {
        let now = Instant::now();
        Gap {
            down: now,
            mark: now,
            parts: Vec::new(),
        }
    }

    /// The part of the gap from the last mark till now.
    fn part(&mut self, what: &'static str) {
        let now = Instant::now();
        self.parts.push((what, (now - self.mark).as_secs()));
        self.mark = now;
    }

    /// `down 48s (stopping 5s, the last copy 2s, ...)`.
    fn said(&self) -> String {
        let parts: Vec<String> = self
            .parts
            .iter()
            .map(|(what, s)| format!("{what} {}", seconds(*s)))
            .collect();
        format!(
            "down {} ({})",
            seconds(self.down.elapsed().as_secs()),
            parts.join(", ")
        )
    }
}

/// Gives the claim's name to `new_pv` (deleting the old claim and the
/// temporary one, their volumes kept), and starts the app again.
async fn finish(
    k: &Kube,
    ns: &str,
    claim: &str,
    new_pv: &str,
    workload: Option<&Workload>,
    mut gap: Option<Gap>,
) -> Result<()> {
    let pv = k
        .get(&["get", "pv", new_pv])
        .await?
        .ok_or_else(|| anyhow!("{new_pv} is gone"))?;
    let again: Value = serde_json::from_str(annotation(&pv, CLAIM_ANNOTATION).unwrap_or("{}"))
        .context("reading the claim to make again")?;
    // Nothing goes unless both volumes outlive their claims.
    let old_pv = annotation(&pv, MOVED_FROM).unwrap_or_default().to_string();
    for v in [new_pv, old_pv.as_str()]
        .into_iter()
        .filter(|v| !v.is_empty())
    {
        let got = k.get(&["get", "pv", v]).await?;
        if got.is_some_and(|g| g["spec"]["persistentVolumeReclaimPolicy"] != "Retain") {
            bail!("{v} isn't kept (Retain) yet, so no claim is deleted");
        }
    }
    // A run cut short may have left them, holding the claims.
    clean_copy(k, ns, claim).await?;
    let current = k.get(&["-n", ns, "get", "pvc", claim]).await?;
    if let Some(c) = &current
        && c["spec"]["volumeName"] != new_pv
    {
        k.run(&[
            "-n",
            ns,
            "delete",
            "pvc",
            claim,
            "--wait=true",
            "--timeout=2m",
        ])
        .await?;
    }
    let temp = pv["spec"]["claimRef"]["name"].as_str().unwrap_or_default();
    if !temp.is_empty() && temp != claim {
        k.run(&[
            "-n",
            ns,
            "delete",
            "pvc",
            temp,
            "--ignore-not-found",
            "--wait=true",
            "--timeout=2m",
        ])
        .await?;
    }
    if current
        .as_ref()
        .is_none_or(|c| c["spec"]["volumeName"] != new_pv)
    {
        let mut spec = json!({"claimRef": {
            "apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "namespace": ns, "name": claim, "uid": null, "resourceVersion": null}});
        if let Some(class) = again["spec"]["storageClassName"].as_str() {
            spec["storageClassName"] = json!(class);
        }
        k.patch(None, &format!("pv/{new_pv}"), &json!({"spec": spec}))
            .await?;
        k.create(&again).await?;
    }
    k.wait(
        &["-n", ns, "get", "pvc", claim],
        Duration::from_secs(2 * 60),
        &format!("{ns}/{claim} bound to {new_pv}"),
        |c| c.is_some_and(|c| c["status"]["phase"] == "Bound" && c["spec"]["volumeName"] == new_pv),
    )
    .await?;
    let policy = annotation(&pv, POLICY_ANNOTATION).unwrap_or("Delete");
    k.patch(
        None,
        &format!("pv/{new_pv}"),
        &json!({"metadata": {"annotations": {CLAIM_ANNOTATION: null, POLICY_ANNOTATION: null}},
                "spec": {"persistentVolumeReclaimPolicy": policy}}),
    )
    .await?;
    let place = where_is(&pv);
    println!("  {ns}/{claim} is on {new_pv} in {place} now");
    if let Some(g) = gap.as_mut() {
        g.part("handing the claim over");
    }
    if let Some(w) = workload.filter(|w| w.restore > 0) {
        start_again(k, ns, w).await?;
        match gap.as_mut() {
            Some(g) => {
                g.part("starting");
                println!("{} is back on {new_pv} in {place}: {}", w.id(), g.said());
            }
            None => println!("{} is back on {new_pv} in {place}", w.id()),
        }
    }
    if !old_pv.is_empty() {
        println!(
            "The old volume {old_pv} is kept: `uz kube volume move {ns}/{claim} --purge` \
             deletes it"
        );
    }
    Ok(())
}

/// Scales a workload a move stopped back to its replicas, and waits for
/// it to be ready.
async fn start_again(k: &Kube, ns: &str, w: &Workload) -> Result<()> {
    let replicas = format!("--replicas={}", w.restore);
    k.run(&["-n", ns, "scale", &w.id(), &replicas]).await?;
    k.run(&[
        "-n",
        ns,
        "annotate",
        &w.id(),
        &format!("{REPLICAS_ANNOTATION}-"),
    ])
    .await?;
    k.run(&["-n", ns, "rollout", "status", &w.id(), "--timeout=10m"])
        .await?;
    Ok(())
}

async fn purge_claim(k: &Kube, ns: &str, claim: &str, dry_run: bool) -> Result<()> {
    let id = format!("{ns}/{claim}");
    let (kept, pending) = left_by_moves(k, &id).await?;
    if let Some(pv) = pending.first() {
        bail!(
            "a move of {id} was cut short after its last copy, onto {}: finish it first \
             (`uz kube volume move {id} --to {}`)",
            name(pv),
            where_is(pv)
        );
    }
    let selector = format!("{COPY_LABEL}={}", volume::label_value(claim));
    let copies: Vec<Value> = k
        .items(&["-n", ns, "get", "pvc", "-l", &selector])
        .await?
        .into_iter()
        .filter(|c| annotation(c, MOVE_OF) == Some(id.as_str()))
        .collect();
    if kept.is_empty() && copies.is_empty() {
        println!("No move of {id} kept anything");
        return Ok(());
    }
    for pv in &kept {
        println!(
            "  {} ({}, {}, moved to {} at {})",
            name(pv),
            pv["spec"]["capacity"]["storage"].as_str().unwrap_or("?"),
            where_is(pv),
            annotation(pv, MOVED_TO).unwrap_or("?"),
            annotation(pv, MOVED_AT).unwrap_or("?")
        );
    }
    for c in &copies {
        println!("  {ns}/{} (the copy of a move not finished)", name(c));
    }
    if dry_run {
        println!("would be deleted, with their data");
        return Ok(());
    }
    clean_copy(k, ns, claim).await?;
    let mut gone = Vec::new();
    for c in &copies {
        if let Some(pv) = c["spec"]["volumeName"].as_str().filter(|v| !v.is_empty()) {
            k.patch(
                None,
                &format!("pv/{pv}"),
                &json!({"spec": {"persistentVolumeReclaimPolicy": "Delete"}}),
            )
            .await?;
            gone.push(pv.to_string());
        }
        k.run(&[
            "-n",
            ns,
            "delete",
            "pvc",
            name(c),
            "--wait=true",
            "--timeout=2m",
        ])
        .await?;
    }
    for pv in &kept {
        k.patch(
            None,
            &format!("pv/{}", name(pv)),
            &json!({"spec": {"persistentVolumeReclaimPolicy": "Delete"}}),
        )
        .await?;
        gone.push(name(pv).to_string());
    }
    for pv in &gone {
        k.wait(
            &["get", "pv", pv],
            Duration::from_secs(3 * 60),
            &format!("{pv} deleted by its driver"),
            |p| p.is_none(),
        )
        .await?;
        println!("  deleted {pv}");
    }
    Ok(())
}
