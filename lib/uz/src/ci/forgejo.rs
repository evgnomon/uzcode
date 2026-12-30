// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The part of Forgejo's API (15 and up) `uz ci` uses: the jobs waiting
//! for a runner in a scope, the runs they come from, and ephemeral runners,
//! registered for one job and removed by Forgejo once it is done. And the
//! runners' own protocol (Connect, as JSON), as far as it takes to refuse a
//! job: a runner is the only one who can end a job and write in its log.

use super::origin::Run;
use super::{Job, Runner};
use anyhow::{Context, Result, bail};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

/// Forgejo's API at `url`, as the holder of `token`.
pub struct Forgejo {
    client: reqwest::Client,
    url: String,
    api: String,
    token: String,
}

/// A runner in a scope's list.
#[derive(Debug, Clone, Deserialize)]
pub struct RunnerInfo {
    pub id: i64,
    #[serde(default)]
    pub name: String,
}

impl Forgejo {
    pub fn new(url: &str, token: &str) -> Result<Self> {
        // graviola is pure Rust, see `kube::cloudflare::client`.
        let _ = rustls_graviola::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .context("making the HTTP client")?;
        let url = url.trim_end_matches('/').to_string();
        Ok(Self {
            client,
            api: format!("{url}/api/v1"),
            url,
            token: token.trim().to_string(),
        })
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<(u16, String)> {
        let what = format!("{method} {path}");
        let mut req = self
            .client
            .request(method, format!("{}{path}", self.api))
            .header("Authorization", format!("token {}", self.token))
            .header("Accept", "application/json")
            .query(query);
        if let Some(body) = body {
            req = req.json(&body);
        }
        let resp = req.send().await.with_context(|| what.clone())?;
        let status = resp.status().as_u16();
        let text = resp.text().await.with_context(|| what.clone())?;
        Ok((status, text))
    }

    async fn ok(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<String> {
        let (status, text) = self.send(method.clone(), path, query, body).await?;
        if !(200..300).contains(&status) {
            bail!("{method} {path}: {status} {}", text.trim());
        }
        Ok(text)
    }

    /// The jobs waiting or running in `scope` (an API path, see
    /// [`super::scope_path`]) that a runner with `labels` could take.
    pub async fn jobs(&self, scope: &str, labels: &[String]) -> Result<Vec<Job>> {
        let path = format!("{scope}/actions/runners/jobs");
        let text = self
            .ok(
                reqwest::Method::GET,
                &path,
                &[("labels", labels.join(","))],
                None,
            )
            .await?;
        let jobs: Option<Vec<Job>> =
            serde_json::from_str(&text).with_context(|| format!("reading GET {path}"))?;
        Ok(jobs.unwrap_or_default())
    }

    /// GETs `path`; `None` when there is no such thing.
    async fn find(&self, path: &str) -> Result<Option<Value>> {
        let (status, text) = self.send(reqwest::Method::GET, path, &[], None).await?;
        match status {
            404 => Ok(None),
            200 => serde_json::from_str(&text)
                .map(Some)
                .with_context(|| format!("reading GET {path}")),
            _ => bail!("GET {path}: {status} {}", text.trim()),
        }
    }

    /// The name (`OWNER/REPO`) of repository `id`.
    pub async fn repo_name(&self, id: i64) -> Result<Option<String>> {
        let repo = self.find(&format!("/repositories/{id}")).await?;
        Ok(repo.and_then(|r| r["full_name"].as_str().map(String::from)))
    }

    /// Pull request `number` of `repo`.
    pub async fn pull(&self, repo: &str, number: i64) -> Result<Option<Value>> {
        self.find(&format!("/repos/{repo}/pulls/{number}")).await
    }

    /// Run `id` of `repo`.
    pub async fn run(&self, repo: &str, id: i64) -> Result<Option<Run>> {
        let path = format!("/repos/{repo}/actions/runs/{id}");
        let Some(run) = self.find(&path).await? else {
            return Ok(None);
        };
        serde_json::from_value(run)
            .map(Some)
            .with_context(|| format!("reading GET {path}"))
    }

    /// Every run of `repo` made by one of `events` and in one of
    /// `statuses`, or an error when the list came out short.
    pub async fn runs(&self, repo: &str, events: &[&str], statuses: &[&str]) -> Result<Vec<Run>> {
        #[derive(Deserialize)]
        struct Page {
            total_count: usize,
            workflow_runs: Option<Vec<Run>>,
        }
        let path = format!("/repos/{repo}/actions/runs");
        let filter = events
            .iter()
            .map(|e| ("event", e.to_string()))
            .chain(statuses.iter().map(|s| ("status", s.to_string())));
        let mut all: std::collections::BTreeMap<i64, Run> = Default::default();
        for page in 1.. {
            let query: Vec<(&str, String)> = filter
                .clone()
                .chain([("limit", "50".to_string()), ("page", page.to_string())])
                .collect();
            let text = self.ok(reqwest::Method::GET, &path, &query, None).await?;
            let found: Page =
                serde_json::from_str(&text).with_context(|| format!("reading GET {path}"))?;
            let runs = found.workflow_runs.unwrap_or_default();
            let none = runs.is_empty();
            all.extend(runs.into_iter().map(|r| (r.id, r)));
            if all.len() >= found.total_count {
                break;
            }
            if none {
                bail!(
                    "GET {path}: {} of the {} runs came",
                    all.len(),
                    found.total_count
                );
            }
        }
        Ok(all.into_values().collect())
    }

    /// The ids of the jobs of run `index` of `repo`, and whether they're
    /// all done, as the run's page says it: no API of Forgejo 15 does. A
    /// token doesn't log in to a page, so it's asked for without one, and
    /// `None` is a page only people who are logged in get to see.
    pub async fn jobs_of_run(&self, repo: &str, index: i64) -> Result<Option<(Vec<i64>, bool)>> {
        let url = format!("{}/{repo}/actions/runs/{index}", self.url);
        let what = format!("POST {url}");
        let resp = self
            .client
            .post(&url)
            .json(&json!({"logCursors": []}))
            .send()
            .await
            .with_context(|| what.clone())?;
        let status = resp.status().as_u16();
        let text = resp.text().await.with_context(|| what.clone())?;
        if status == 429 || status >= 500 {
            bail!("{what}: {status}");
        }
        Ok((status == 200)
            .then(|| parse_run_page(&text, index))
            .flatten())
    }

    /// One call of the runners' protocol, as `runner`.
    async fn rpc(&self, runner: &Runner, method: &str, body: Value) -> Result<Value> {
        let resp = self
            .client
            .post(format!(
                "{}/api/actions/runner.v1.RunnerService/{method}",
                self.url
            ))
            .header("x-runner-uuid", &runner.uuid)
            .header("x-runner-token", &runner.token)
            .json(&body)
            .send()
            .await
            .with_context(|| method.to_string())?;
        let status = resp.status();
        let text = resp.text().await.with_context(|| method.to_string())?;
        if !status.is_success() {
            bail!("{method}: {status} {}", text.trim());
        }
        serde_json::from_str(&text).with_context(|| format!("reading {method}"))
    }

    /// Takes `job` as `runner`, which answers to `labels`, and ends it as
    /// failed with `lines` in its log. No pod has anything to do with it.
    pub async fn fail_job(
        &self,
        runner: &Runner,
        labels: &[String],
        job: &Job,
        lines: &[String],
    ) -> Result<()> {
        let me = json!({"version": env!("UZCODE_VERSION"), "labels": labels});
        self.rpc(runner, "Declare", me).await?;
        let asked = json!({"tasksVersion": "0", "handle": job.handle});
        let got = self.rpc(runner, "FetchSingleTask", asked).await?;
        let task = &got["task"];
        // An int64 is a string in Protobuf's JSON.
        let Some(id) = task["id"].as_str() else {
            bail!("Forgejo didn't hand the job over: it's gone, or waits for another one");
        };
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let rows: Vec<Value> = lines
            .iter()
            .map(|l| json!({"time": now, "content": l}))
            .collect();
        let log = json!({"taskId": id, "index": "0", "rows": rows, "noMore": true});
        let logged = self.rpc(runner, "UpdateLog", log).await;
        // Its steps never ran, and the log is the job's own.
        let steps: Vec<Value> = (0..steps_of(task))
            .map(|i| json!({"id": i.to_string(), "result": "RESULT_SKIPPED"}))
            .collect();
        let state = json!({"state": {
            "id": id, "result": "RESULT_FAILURE",
            "startedAt": now, "stoppedAt": now, "steps": steps,
        }});
        self.rpc(runner, "UpdateTask", state).await?;
        logged.map(|_| ())
    }

    /// Registers an ephemeral runner named `name` in `scope`.
    pub async fn register(&self, scope: &str, name: &str, description: &str) -> Result<Runner> {
        let path = format!("{scope}/actions/runners");
        let body = json!({"name": name, "description": description, "ephemeral": true});
        let text = self
            .ok(reqwest::Method::POST, &path, &[], Some(body))
            .await?;
        serde_json::from_str(&text).with_context(|| format!("reading POST {path}"))
    }

    /// The runners registered in `scope` itself.
    pub async fn runners(&self, scope: &str) -> Result<Vec<RunnerInfo>> {
        let path = format!("{scope}/actions/runners");
        let mut all = Vec::new();
        for page in 1.. {
            let query = [
                ("visible", "false".to_string()),
                ("limit", "50".to_string()),
                ("page", page.to_string()),
            ];
            let text = self.ok(reqwest::Method::GET, &path, &query, None).await?;
            let found = parse_runners(&text).with_context(|| format!("reading GET {path}"))?;
            let last = found.len() < 50;
            all.extend(found);
            if last {
                break;
            }
        }
        Ok(all)
    }

    /// Removes runner `id` from `scope`; one that is gone already is fine.
    pub async fn unregister(&self, scope: &str, id: i64) -> Result<()> {
        let path = format!("{scope}/actions/runners/{id}");
        let (status, text) = self.send(reqwest::Method::DELETE, &path, &[], None).await?;
        if status != 404 && !(200..300).contains(&status) {
            bail!("DELETE {path}: {status} {}", text.trim());
        }
        Ok(())
    }
}

/// The jobs in the JSON of run `index`'s page, and whether they're all
/// done; `None` when it isn't that.
fn parse_run_page(text: &str, index: i64) -> Option<(Vec<i64>, bool)> {
    let page: Value = serde_json::from_str(text).ok()?;
    let run = &page["state"]["run"];
    if !run["link"]
        .as_str()?
        .ends_with(&format!("/actions/runs/{index}"))
    {
        return None;
    }
    let jobs = run["jobs"]
        .as_array()?
        .iter()
        .map(|j| j["id"].as_i64())
        .collect::<Option<Vec<i64>>>()?;
    (!jobs.is_empty()).then_some((jobs, run["done"] == true))
}

/// How many steps the task's job has: its workflow has that one job.
fn steps_of(task: &Value) -> usize {
    task["workflowPayload"]
        .as_str()
        .and_then(|p| base64::engine::general_purpose::STANDARD.decode(p).ok())
        .and_then(|p| serde_yaml::from_slice::<Value>(&p).ok())
        .and_then(|w| {
            let job = w["jobs"].as_object()?.values().next()?.clone();
            job["steps"].as_array().map(Vec::len)
        })
        .unwrap_or(0)
}

/// The runners in a list, which is an array, or an object with one in
/// `runners` or `data`.
fn parse_runners(text: &str) -> Result<Vec<RunnerInfo>> {
    let v: Value = serde_json::from_str(text)?;
    let list = if v.is_array() {
        v
    } else if v["runners"].is_array() {
        v["runners"].clone()
    } else if v["data"].is_array() {
        v["data"].clone()
    } else {
        Value::Array(vec![])
    };
    Ok(serde_json::from_value(list)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_api_answers() {
        // As Forgejo 15 answers GET .../actions/runners/jobs.
        let text = r#"[{"id":301,"attempt":1,"handle":"9d52c7d8","repo_id":1,"owner_id":1,
            "name":"test","needs":null,"runs_on":["debian"],"task_id":0,"status":"waiting"}]"#;
        let jobs: Option<Vec<Job>> = serde_json::from_str(text).unwrap();
        let jobs = jobs.unwrap();
        assert_eq!(jobs[0].handle, "9d52c7d8");
        assert_eq!(jobs[0].runs_on.as_deref().unwrap(), ["debian"]);
        let none: Option<Vec<Job>> = serde_json::from_str("null").unwrap();
        assert!(none.is_none());
        let r: Runner = serde_json::from_str(r#"{"id":5,"uuid":"u","token":"t"}"#).unwrap();
        assert_eq!(r.id, 5);
        assert_eq!(parse_runners(r#"[{"id":1,"name":"a"}]"#).unwrap()[0].id, 1);
        assert_eq!(
            parse_runners(r#"{"runners":[{"id":2,"name":"b"}]}"#).unwrap()[0].name,
            "b"
        );
        assert!(parse_runners("{}").unwrap().is_empty());
    }
}
