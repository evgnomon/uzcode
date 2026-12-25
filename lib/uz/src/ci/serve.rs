// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz ci serve`, the controller: every few seconds it reads the pools,
//! asks Forgejo for each pool's jobs, and starts or removes job pods as
//! [`super::reconcile`] says. It holds no state of its own: the pods (their
//! labels and annotations) are the state, so a restart picks up where the
//! last one left.

use super::forgejo::Forgejo;
use super::kubeapi::Kube;
use super::{
    Action, CONTROLLER, Job, MANAGED_BY, NAMESPACE, POOLS_CONFIG, PodState, Pool, Pools,
    SYSTEM_NAMESPACE, Setup, is_pools_runner, job_objects, kernel_from_env, pod_states,
    pools_from_config, reconcile, runner_name, scope_path,
};
use anyhow::{Context, Result};
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How often the controller looks.
const INTERVAL: Duration = Duration::from_secs(5);
/// Every how many rounds it removes runners nobody runs.
const SWEEP_EVERY: u64 = 12;
/// How long it waits before trying a job again whose runner failed, the
/// first time; twice as long each time after, up to [`MAX_BACKOFF`].
const BACKOFF: u64 = 30;
const MAX_BACKOFF: u64 = 900;

/// The jobs whose runner failed: how often, and when it may try again.
type Backoff = std::collections::HashMap<String, (u32, u64)>;

/// What the Deployment gives the controller in its environment.
pub struct Config {
    pub setup: Setup,
    pub token: String,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let var = |name: &str| {
            std::env::var(name)
                .with_context(|| format!("{name} is not set: `uz ci enable` sets it"))
        };
        Ok(Self {
            setup: Setup {
                image: var("UZ_CI_RUNNER_IMAGE")?,
                forgejo_url: var("UZ_CI_FORGEJO_URL")?,
                pull_secret: !var("UZ_CI_PULL_SECRET").unwrap_or_default().is_empty(),
                zoned: var("UZ_CI_ZONED").is_ok_and(|z| z == "1"),
                kernel: kernel_from_env(|name| std::env::var(name).ok()),
            },
            token: var("UZ_CI_TOKEN")?,
        })
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn log(line: &str) {
    println!("{line}");
}

/// The pools in the [`POOLS_CONFIG`] ConfigMap, read each round so a
/// change counts at once; none without it.
async fn read_pools(kube: &Kube) -> Result<Pools> {
    match kube
        .get(SYSTEM_NAMESPACE, "configmaps", POOLS_CONFIG)
        .await?
    {
        Some(config) => pools_from_config(&config),
        None => Ok(Pools::new()),
    }
}

/// Runs until it is told to stop.
pub async fn run(config: Config) -> Result<()> {
    let forgejo = Forgejo::new(&config.setup.forgejo_url, &config.token)?;
    let kube = Kube::in_cluster()?;
    log(&format!(
        "uz ci serve {}: jobs from {} run in {NAMESPACE}{}",
        env!("UZCODE_VERSION"),
        config.setup.forgejo_url,
        if config.setup.zoned {
            ", on the ci zone's nodes"
        } else {
            ""
        }
    ));
    log(&format!("jobs run {}", config.setup.kernel.describe()));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut last_error = String::new();
    let mut backoff = Backoff::new();
    for round_no in 0.. {
        let sweep = round_no % SWEEP_EVERY == 0;
        match round(&forgejo, &kube, &config.setup, sweep, &mut backoff).await {
            Ok(()) => last_error.clear(),
            Err(e) => {
                // Say it once, not every five seconds.
                let e = format!("{e:#}");
                if e != last_error {
                    log(&format!("error: {e}"));
                    last_error = e;
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(INTERVAL) => {}
            _ = term.recv() => break,
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    log("stopping; the jobs running go on, and the next controller takes them over");
    Ok(())
}

async fn round(
    forgejo: &Forgejo,
    kube: &Kube,
    setup: &Setup,
    sweep: bool,
    backoff: &mut Backoff,
) -> Result<()> {
    let pools = read_pools(kube).await?;
    let selector = format!("{MANAGED_BY}={CONTROLLER}");
    let pods = pod_states(&kube.list(NAMESPACE, "pods", &selector).await?);

    // Pods of a pool that is gone: `uz ci down` removes its runners.
    for pod in pods.iter().filter(|p| !pools.contains_key(&p.pool)) {
        log(&format!("{}: its pool {} is gone", pod.name, pod.pool));
        remove(kube, None, &pod.name, None).await;
    }

    for (name, pool) in &pools {
        if let Err(e) = serve_pool(forgejo, kube, setup, name, pool, &pods, sweep, backoff).await {
            log(&format!("pool {name}: {e:#}"));
        }
    }

    // A token whose pod never came.
    let secrets = kube.list(NAMESPACE, "secrets", &selector).await?;
    let pod_names: BTreeSet<&str> = pods.iter().map(|p| p.name.as_str()).collect();
    for s in secrets["items"].as_array().into_iter().flatten() {
        let name = s["metadata"]["name"].as_str().unwrap_or_default();
        let young = s["metadata"]["creationTimestamp"]
            .as_str()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
            .is_some_and(|t| now().saturating_sub(t.timestamp().max(0) as u64) < 60);
        if !name.is_empty() && !young && !pod_names.contains(name) {
            let _ = kube.delete(NAMESPACE, "secrets", name).await;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn serve_pool(
    forgejo: &Forgejo,
    kube: &Kube,
    setup: &Setup,
    name: &str,
    pool: &Pool,
    pods: &[PodState],
    sweep: bool,
    backoff: &mut Backoff,
) -> Result<()> {
    let scope = scope_path(&pool.scope)?;
    if sweep {
        sweep_runners(forgejo, &scope, name, pods).await?;
    }
    let labels: Vec<String> = pool.labels.keys().cloned().collect();
    let jobs = forgejo.jobs(&scope, &labels).await?;
    // Forget the jobs that are no more.
    let listed: BTreeSet<&str> = jobs.iter().map(|j| j.handle.as_str()).collect();
    backoff.retain(|h, _| listed.contains(h.as_str()));
    for action in reconcile(name, pool, &jobs, pods, now()) {
        match action {
            Action::Start(job) => {
                if backoff.get(&job.handle).is_some_and(|(_, at)| now() < *at) {
                    continue;
                }
                if let Err(e) = start(forgejo, kube, setup, &scope, name, pool, &job).await {
                    log(&format!(
                        "pool {name}: job {} ({}): could not start: {e:#}",
                        job.id, job.name
                    ));
                }
            }
            Action::Remove {
                pod,
                runner,
                why,
                failed,
            } => {
                log(&format!("{pod}: {why}"));
                if let Some(handle) = failed {
                    // What the runner said, before its pod goes.
                    if let Ok(tail) = kube.log_tail(NAMESPACE, &pod, "job", 5).await {
                        for line in tail.lines() {
                            log(&format!("{pod}:   {line}"));
                        }
                    }
                    let (n, _) = backoff.get(&handle).copied().unwrap_or((0, 0));
                    let wait = (BACKOFF << n.min(5)).min(MAX_BACKOFF);
                    backoff.insert(handle, (n + 1, now() + wait));
                    log(&format!(
                        "{pod}: its job waits still; trying again in {wait}s"
                    ));
                }
                remove(kube, Some((forgejo, &scope)), &pod, runner).await;
            }
        }
    }
    Ok(())
}

/// Registers a runner for `job` and starts its pod; undoes what it did
/// when a step fails.
async fn start(
    forgejo: &Forgejo,
    kube: &Kube,
    setup: &Setup,
    scope: &str,
    name: &str,
    pool: &Pool,
    job: &Job,
) -> Result<()> {
    let description = format!("uz ci, pool {name}, job {}", job.id);
    let runner = forgejo
        .register(scope, &runner_name(name, job), &description)
        .await?;
    let (secret, pod) = job_objects(setup, name, pool, job, &runner, now());
    let pod_name = pod["metadata"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let made = async {
        kube.create(NAMESPACE, "secrets", &secret).await?;
        kube.create(NAMESPACE, "pods", &pod).await
    }
    .await;
    if let Err(e) = made {
        remove(kube, Some((forgejo, scope)), &pod_name, Some(runner.id)).await;
        return Err(e);
    }
    log(&format!(
        "{pod_name}: started for job {} ({}) of {}, runner {}",
        job.id, job.name, pool.scope, runner.id
    ));
    Ok(())
}

/// Removes a pod, its token, and its runner from Forgejo when it knows the
/// scope; logs what it couldn't.
async fn remove(kube: &Kube, forgejo: Option<(&Forgejo, &str)>, pod: &str, runner: Option<i64>) {
    for kind in ["pods", "secrets"] {
        if let Err(e) = kube.delete(NAMESPACE, kind, pod).await {
            log(&format!("{pod}: {e:#}"));
        }
    }
    if let (Some((forgejo, scope)), Some(id)) = (forgejo, runner)
        && let Err(e) = forgejo.unregister(scope, id).await
    {
        log(&format!("{pod}: removing runner {id}: {e:#}"));
    }
}

/// Removes the pool's runners no pod runs for: Forgejo keeps an ephemeral
/// runner that never got its job for good.
async fn sweep_runners(
    forgejo: &Forgejo,
    scope: &str,
    name: &str,
    pods: &[PodState],
) -> Result<()> {
    let ours: BTreeSet<i64> = pods.iter().filter_map(|p| p.runner).collect();
    for r in forgejo.runners(scope).await? {
        if is_pools_runner(name, &r.name) && !ours.contains(&r.id) {
            log(&format!("runner {} ({}): no pod runs it", r.id, r.name));
            forgejo.unregister(scope, r.id).await?;
        }
    }
    Ok(())
}
