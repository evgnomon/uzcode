// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz ci serve`, the controller: every few seconds it reads the pools,
//! asks Forgejo for each pool's jobs, and starts or removes job pods as
//! [`super::reconcile`] says. It holds no state of its own: the pods (their
//! labels and annotations) are the state, so a restart picks up where the
//! last one left. What it keeps in [`Memory`] only saves asking again.
//!
//! A job from a fork's pull request, or one it can't tell that of
//! ([`super::origin`]), it takes itself and ends, with the reason in the
//! job's log.

use super::forgejo::Forgejo;
use super::kubeapi::Kube;
use super::origin::{self, Known, Origin, Suspects};
use super::{
    Action, CONTROLLER, Job, MANAGED_BY, NAMESPACE, POOLS_CONFIG, PodState, Pool, Pools,
    SYSTEM_NAMESPACE, Setup, is_pools_runner, job_objects, kernel_from_env, pod_states,
    pools_from_config, reconcile, refusal_log, runner_name, scope_path, waiting,
};
use anyhow::{Context, Result};
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How often the controller looks.
const INTERVAL: Duration = Duration::from_secs(5);
/// Every how many rounds it removes runners nobody runs.
const SWEEP_EVERY: u64 = 12;
/// How long it waits before trying a job again whose runner failed, the
/// first time; twice as long each time after, up to [`MAX_BACKOFF`].
const BACKOFF: u64 = 30;
const MAX_BACKOFF: u64 = 900;

/// How often it asks where a job comes from while Forgejo doesn't answer,
/// about a minute long, before the job counts as one nobody can tell.
const TRIES: u32 = 12;

/// What it knows of a pool's jobs, each by its handle.
#[derive(Default)]
struct Memory {
    /// The jobs whose runner failed, or that couldn't be refused: how
    /// often, and when it may try again.
    backoff: HashMap<String, (u32, u64)>,
    /// Where they come from, which never changes.
    origins: HashMap<String, Origin>,
    /// How often asking that failed.
    tries: HashMap<String, u32>,
    known: Known,
}

impl Memory {
    /// Forgets the jobs that are no more.
    fn keep(&mut self, jobs: &[Job]) {
        let listed: BTreeSet<&str> = jobs.iter().map(|j| j.handle.as_str()).collect();
        self.backoff.retain(|h, _| listed.contains(h.as_str()));
        self.origins.retain(|h, _| listed.contains(h.as_str()));
        self.tries.retain(|h, _| listed.contains(h.as_str()));
    }

    fn held_back(&self, handle: &str) -> bool {
        self.backoff.get(handle).is_some_and(|(_, at)| now() < *at)
    }

    /// Holds `handle` back for a while, longer each time; how long.
    fn hold_back(&mut self, handle: String) -> u64 {
        let (n, _) = self.backoff.get(&handle).copied().unwrap_or((0, 0));
        let wait = (BACKOFF << n.min(5)).min(MAX_BACKOFF);
        self.backoff.insert(handle, (n + 1, now() + wait));
        wait
    }
}

/// Each pool's, by its name.
type Memories = HashMap<String, Memory>;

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
    let mut memories = Memories::new();
    for round_no in 0.. {
        let sweep = round_no % SWEEP_EVERY == 0;
        match round(&forgejo, &kube, &config.setup, sweep, &mut memories).await {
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
    memories: &mut Memories,
) -> Result<()> {
    let pools = read_pools(kube).await?;
    memories.retain(|name, _| pools.contains_key(name));
    let selector = format!("{MANAGED_BY}={CONTROLLER}");
    let pods = pod_states(&kube.list(NAMESPACE, "pods", &selector).await?);

    // Pods of a pool that is gone: `uz ci down` removes its runners.
    for pod in pods.iter().filter(|p| !pools.contains_key(&p.pool)) {
        log(&format!("{}: its pool {} is gone", pod.name, pod.pool));
        remove(kube, None, &pod.name, None).await;
    }

    for (name, pool) in &pools {
        let memory = memories.entry(name.clone()).or_default();
        if let Err(e) = serve_pool(forgejo, kube, setup, name, pool, &pods, sweep, memory).await {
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
    memory: &mut Memory,
) -> Result<()> {
    let scope = scope_path(&pool.scope)?;
    if sweep {
        sweep_runners(forgejo, &scope, name, pods).await?;
    }
    let labels: Vec<String> = pool.labels.keys().cloned().collect();
    let jobs = forgejo.jobs(&scope, &labels).await?;
    memory.keep(&jobs);
    find_origins(forgejo, name, &waiting(name, pool, &jobs, pods), memory).await;
    for action in reconcile(name, pool, &jobs, pods, &memory.origins, now()) {
        match action {
            Action::Refuse { job, why } => {
                if memory.held_back(&job.handle) {
                    continue;
                }
                let what = format!("pool {name}: job {} ({})", job.id, job.name);
                match refuse(forgejo, &scope, name, &labels, &job, &why).await {
                    Ok(()) => log(&format!("{what}: refused, {why}")),
                    Err(e) => {
                        let wait = memory.hold_back(job.handle.clone());
                        log(&format!(
                            "{what}: gets no pod, {why}; could not say so on the job, trying \
                             again in {wait}s: {e:#}"
                        ));
                    }
                }
            }
            Action::Start(job) => {
                if memory.held_back(&job.handle) {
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
                    let wait = memory.hold_back(handle);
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

/// Finds out where the `jobs` come from that `memory` doesn't know of yet.
/// They were listed before this asks for the runs, so their runs are there.
/// A job stays out of `memory.origins`, and so gets no pod, while Forgejo
/// doesn't answer; after [`TRIES`] times it's one nobody can tell.
async fn find_origins(forgejo: &Forgejo, pool: &str, jobs: &[&Job], memory: &mut Memory) {
    // The repositories' names and suspects, asked for once.
    let mut repos: HashMap<i64, (String, Option<Suspects>)> = HashMap::new();
    for job in jobs {
        if memory.origins.contains_key(&job.handle) {
            continue;
        }
        let origin = match find_origin(forgejo, job, &mut repos, &mut memory.known).await {
            Ok(origin) => origin,
            Err(e) => {
                let tries = memory.tries.entry(job.handle.clone()).or_default();
                *tries += 1;
                if *tries == 1 {
                    log(&format!(
                        "pool {pool}: job {} ({}) waits: can't tell yet where it comes from: {e:#}",
                        job.id, job.name
                    ));
                }
                if *tries < TRIES {
                    continue;
                }
                Origin::Unknown("Forgejo didn't answer when asked".into())
            }
        };
        memory.origins.insert(job.handle.clone(), origin);
    }
}

async fn find_origin(
    forgejo: &Forgejo,
    job: &Job,
    repos: &mut HashMap<i64, (String, Option<Suspects>)>,
    known: &mut Known,
) -> Result<Origin> {
    let (repo, suspects) = match repos.entry(job.repo_id) {
        Entry::Occupied(found) => found.into_mut(),
        Entry::Vacant(free) => match forgejo.repo_name(job.repo_id).await? {
            Some(repo) => free.insert((repo, None)),
            None => {
                return Ok(Origin::Unknown(format!(
                    "Forgejo has no repository {} for it",
                    job.repo_id
                )));
            }
        },
    };
    origin::of_job(forgejo, repo, job, suspects, known).await
}

/// Takes `job` with a runner of its own and ends it, saying `why` in its
/// log. It starts nothing.
async fn refuse(
    forgejo: &Forgejo,
    scope: &str,
    name: &str,
    labels: &[String],
    job: &Job,
    why: &str,
) -> Result<()> {
    let description = format!("uz ci, pool {name}, refuses job {}", job.id);
    let runner = forgejo
        .register(scope, &runner_name(name, job), &description)
        .await?;
    let said = forgejo
        .fail_job(&runner, labels, job, &refusal_log(why))
        .await;
    // Forgejo removes it with the job; this is for when there was none.
    let gone = forgejo.unregister(scope, runner.id).await;
    said.and(gone)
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Json;
    use axum::extract::{Path, State};
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    /// What the stand-in Forgejo answers, and what it was told.
    #[derive(Default)]
    struct Fake {
        /// The pull requests' runs, as `.../actions/runs` lists them.
        runs: Vec<Value>,
        /// Each run's jobs, by its index; one that isn't there has a page
        /// only people who are logged in see.
        pages: HashMap<i64, Vec<i64>>,
        /// Forgejo is down for everything but the repository's name.
        down: bool,
        calls: Vec<(String, Value)>,
    }

    type Shared = Arc<Mutex<Fake>>;

    async fn fake(fake: Fake) -> (Forgejo, Shared) {
        let shared: Shared = Arc::new(Mutex::new(fake));
        let runs = |State(f): State<Shared>| async move {
            let f = f.lock().unwrap();
            if f.down {
                return Err(StatusCode::BAD_GATEWAY);
            }
            Ok(Json(
                json!({"total_count": f.runs.len(), "workflow_runs": f.runs}),
            ))
        };
        let run = |State(f): State<Shared>, Path(id): Path<i64>| async move {
            let f = f.lock().unwrap();
            let found = f.runs.iter().find(|r| r["id"] == id).cloned();
            found.map(Json).ok_or(StatusCode::NOT_FOUND)
        };
        let page = |State(f): State<Shared>, Path(index): Path<i64>| async move {
            let f = f.lock().unwrap();
            let jobs = f.pages.get(&index).ok_or(StatusCode::NOT_FOUND)?;
            let jobs: Vec<Value> = jobs.iter().map(|id| json!({"id": id})).collect();
            Ok::<_, StatusCode>(Json(json!({"state": {"run": {
                "link": format!("/uzcode/app/actions/runs/{index}"), "jobs": jobs, "done": true,
            }}})))
        };
        let rpc = |State(f): State<Shared>, Path(method): Path<String>, Json(b): Json<Value>| async move {
            f.lock().unwrap().calls.push((method.clone(), b));
            // A workflow of two steps, as the runner gets it.
            Json(match method.as_str() {
                "FetchSingleTask" => json!({"task": {"id": "9", "workflowPayload":
                    "am9iczoKICBhOgogICAgc3RlcHM6CiAgICAgIC0gcnVuOiBhCiAgICAgIC0gcnVuOiBiCg=="}}),
                _ => json!({}),
            })
        };
        let app = axum::Router::new()
            .route(
                "/api/v1/repositories/7",
                get(|| async { Json(json!({"full_name": "uzcode/app"})) }),
            )
            .route("/api/v1/repos/uzcode/app/actions/runs", get(runs))
            .route("/api/v1/repos/uzcode/app/actions/runs/{id}", get(run))
            .route("/uzcode/app/actions/runs/{index}", post(page))
            .route(
                "/api/v1/orgs/uzcode/actions/runners",
                post(|| async { Json(json!({"id": 5, "uuid": "u", "token": "t"})) }),
            )
            .route(
                "/api/v1/orgs/uzcode/actions/runners/5",
                axum::routing::delete(|| async { StatusCode::NOT_FOUND }),
            )
            .route("/api/actions/runner.v1.RunnerService/{method}", post(rpc))
            .with_state(shared.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        (Forgejo::new(&url, "token").unwrap(), shared)
    }

    fn job(id: i64, run_id: Option<i64>) -> Job {
        Job {
            id,
            attempt: 1,
            handle: format!("h-{id}"),
            name: "test".into(),
            runs_on: Some(vec!["debian".into()]),
            status: "waiting".into(),
            repo_id: 7,
            run_id,
        }
    }

    fn pull_run(id: i64, head_repo: i64) -> Value {
        let payload = json!({"pull_request": {
            "number": 3, "head": {"repo_id": head_repo}, "base": {"repo_id": 7},
        }});
        json!({
            "id": id, "index_in_repo": id - 100, "trigger_event": "pull_request",
            "event_payload": payload.to_string(), "is_fork_pull_request": head_repo != 7,
            "updated": "2026-12-30T20:00:00Z",
        })
    }

    async fn origins(forgejo: &Forgejo, jobs: &[Job], memory: &mut Memory) -> Vec<Option<Origin>> {
        find_origins(forgejo, "uzcode", &jobs.iter().collect::<Vec<_>>(), memory).await;
        let of = |j: &Job| memory.origins.get(&j.handle).cloned();
        jobs.iter().map(of).collect()
    }

    fn is_fork(origin: &Option<Origin>) -> bool {
        matches!(origin, Some(Origin::Fork(_)))
    }

    #[tokio::test]
    async fn tells_a_forks_jobs_from_the_repositorys_own() {
        // Nothing but pushes and its own pull requests.
        let (forgejo, _) = fake(Fake {
            runs: vec![pull_run(101, 7)],
            ..Fake::default()
        })
        .await;
        let found = origins(&forgejo, &[job(1, None)], &mut Memory::default()).await;
        assert_eq!(found, [Some(Origin::Own)]);
        // A fork's run beside it: its page says which jobs are its.
        let (forgejo, _) = fake(Fake {
            runs: vec![pull_run(101, 7), pull_run(102, 8)],
            pages: HashMap::from([(2, vec![20, 21])]),
            ..Fake::default()
        })
        .await;
        let jobs = [job(1, None), job(21, None)];
        let found = origins(&forgejo, &jobs, &mut Memory::default()).await;
        assert_eq!(found[0], Some(Origin::Own));
        assert!(is_fork(&found[1]), "{found:?}");
        // Forgejo 16 names the run, one that isn't there too.
        let jobs = [job(1, Some(101)), job(1, Some(102)), job(1, Some(103))].map(|j| Job {
            handle: format!("r-{:?}", j.run_id),
            ..j
        });
        let found = origins(&forgejo, &jobs, &mut Memory::default()).await;
        assert_eq!(found[0], Some(Origin::Own));
        assert!(is_fork(&found[1]), "{found:?}");
        assert!(matches!(found[2], Some(Origin::Unknown(_))), "{found:?}");
    }

    #[tokio::test]
    async fn a_job_nobody_can_tell_is_refused() {
        // A fork's run whose jobs can't be read: any job may be its.
        let (forgejo, _) = fake(Fake {
            runs: vec![pull_run(102, 8)],
            ..Fake::default()
        })
        .await;
        let found = origins(&forgejo, &[job(1, None)], &mut Memory::default()).await;
        assert!(matches!(found[0], Some(Origin::Unknown(_))), "{found:?}");

        // Forgejo doesn't answer: it waits, with no pod, and is refused in
        // the end.
        let (forgejo, shared) = fake(Fake {
            down: true,
            ..Fake::default()
        })
        .await;
        let mut memory = Memory::default();
        for _ in 1..TRIES {
            let found = origins(&forgejo, &[job(1, None)], &mut memory).await;
            assert_eq!(found, [None]);
        }
        let found = origins(&forgejo, &[job(1, None)], &mut memory).await;
        assert!(matches!(found[0], Some(Origin::Unknown(_))), "{found:?}");
        // One that comes back in time tells after all.
        shared.lock().unwrap().down = false;
        let found = origins(&forgejo, &[job(2, None)], &mut memory).await;
        assert_eq!(found, [Some(Origin::Own)]);
    }

    #[tokio::test]
    async fn a_refused_job_fails_and_says_why() {
        let (forgejo, shared) = fake(Fake::default()).await;
        let labels = ["debian".to_string()];
        refuse(
            &forgejo,
            "/orgs/uzcode",
            "uzcode",
            &labels,
            &job(1, None),
            "no",
        )
        .await
        .unwrap();
        let calls = shared.lock().unwrap().calls.clone();
        let methods: Vec<&str> = calls.iter().map(|(m, _)| m.as_str()).collect();
        assert_eq!(
            methods,
            ["Declare", "FetchSingleTask", "UpdateLog", "UpdateTask"]
        );
        assert_eq!(calls[0].1["labels"], json!(["debian"]));
        assert_eq!(calls[1].1["handle"], "h-1");
        let first = calls[2].1["rows"][0]["content"].as_str().unwrap();
        assert_eq!(first, "uz ci doesn't run this job: no.");
        let state = &calls[3].1["state"];
        assert_eq!(state["result"], "RESULT_FAILURE");
        assert_eq!(state["steps"].as_array().unwrap().len(), 2);
    }
}
