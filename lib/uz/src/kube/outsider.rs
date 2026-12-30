// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz kube outsider`: proves that no outsider starts a pod on the cluster
//! (ADR-0001, Amendment 6), by trying it as one.
//!
//! An account made for the occasion asks for a pod in the three places that
//! make one for somebody, and each has to turn it down:
//!
//! - the API server: with no login, with what the account is logged in
//!   with, and what its RBAC would say were it let in;
//! - the console: a workspace on each controller of this cluster, first in
//!   the trial everyone who signs up gets, then holding nothing;
//! - CI: a pull request from a fork, with a workflow of its own, and once
//!   more after the forge was told to trust it.
//!
//! Someone who may write to the same repository pushes before and after
//! that, and their job has to run, or the refusals would prove little.
//!
//! Everything it makes is thrown away in the end: an account in IAM, two
//! accounts, an organization and a repository in Forgejo, and a pool of
//! `uz ci`. They're all named [`PREFIX`] and a few letters, and one that's
//! left from a run that was cut off goes with the next. The names and
//! addresses are read from the cluster.

use crate::ci::{self, Pool, Pools};
use crate::kube::remote::{kubectl, kubectl_json, kubectl_stdin};
use crate::password::{self, Charset};
use anyhow::{Context, Result, bail};
use base64::Engine;
use reqwest::Method;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// What everything this makes is named, with a few letters after it.
pub const PREFIX: &str = "outsider-check-";
/// The API server's name for an account of IAM: this and its id
/// (`OIDC_PREFIX` in the daemon).
const KUBE_USER_PREFIX: &str = "uzcode:";
/// How long an insider's job may take, a cold node and its image included.
const JOB_WAIT: Duration = Duration::from_secs(900);
/// How long the controller has to refuse a job; it looks every 5 seconds.
const REFUSAL_WAIT: Duration = Duration::from_secs(180);
/// How long the API may go on with what it knew of an account's roles.
const GRANT_WAIT: Duration = Duration::from_secs(180);
/// What makes pods, asked of RBAC in every namespace.
const POD_MAKERS: [(&str, &str); 6] = [
    ("", "pods"),
    ("apps", "deployments"),
    ("apps", "daemonsets"),
    ("apps", "statefulsets"),
    ("batch", "jobs"),
    ("batch", "cronjobs"),
];

/// What was tried, and what came of it.
#[derive(Default)]
struct Report {
    failed: Vec<String>,
}

impl Report {
    /// `what` has to hold; `saw` is what there was.
    fn check(&mut self, what: &str, holds: bool, saw: &str) {
        println!("  {}  {what} ({saw})", if holds { "ok  " } else { "FAIL" });
        if !holds {
            self.failed.push(format!("{what}: {saw}"));
        }
    }
}

/// The parts of the test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Part {
    /// The API server.
    Api,
    /// The console.
    Console,
    /// CI.
    Ci,
}

/// Runs `parts` against the cluster of `context`. An error names what an
/// outsider got, or what couldn't be tried.
pub async fn run(context: &str, parts: &[Part]) -> Result<()> {
    let mut report = Report::default();
    if parts.contains(&Part::Api) || parts.contains(&Part::Console) {
        let site = Site::find(context).await?;
        site.sweep().await?;
        let tried = try_account(&site, parts, &mut report).await;
        let swept = site.sweep().await;
        tried?;
        swept.context("removing the throwaway account from IAM")?;
    }
    if parts.contains(&Part::Ci) {
        let forge = Forge::find(context).await?;
        forge.sweep().await?;
        let tried = forge.try_ci(&mut report).await;
        let swept = forge.sweep().await;
        tried?;
        swept.context("removing the throwaway repository and accounts")?;
    }
    if !report.failed.is_empty() {
        bail!(
            "an outsider isn't kept from starting a pod, or the test proves nothing:\n- {}",
            report.failed.join("\n- ")
        );
    }
    println!("No outsider starts a pod on {context}: all of it was turned down.");
    Ok(())
}

fn letters(n: usize) -> Result<String> {
    let text = password::generate(
        n,
        Charset {
            letters: true,
            digits: true,
            symbols: false,
        },
    )?;
    Ok(text.to_lowercase())
}

fn http() -> Result<reqwest::Client> {
    // graviola is pure Rust, see `kube::cloudflare::client`.
    let _ = rustls_graviola::default_provider().install_default();
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("making the HTTP client")
}

/// The variable `name` of the containers of `what` in `namespace`.
async fn env_of(context: &str, namespace: &str, what: &str, name: &str) -> Result<String> {
    let found = kubectl_json(context, &["-n", namespace, "get", what]).await?;
    find_env(&found, name).with_context(|| format!("{what} in {namespace} has no {name}"))
}

fn find_env(workload: &Value, name: &str) -> Option<String> {
    workload["spec"]["template"]["spec"]["containers"]
        .as_array()?
        .iter()
        .flat_map(|c| c["env"].as_array().into_iter().flatten())
        .find(|e| e["name"] == name)
        .and_then(|e| e["value"].as_str())
        .map(|v| v.trim_end_matches('/').to_string())
}

/// `sql` on `database` of the CloudNativePG cluster in `namespace`.
async fn psql(context: &str, namespace: &str, database: &str, sql: &str) -> Result<String> {
    let primary = kubectl(
        context,
        &[
            "-n",
            namespace,
            "get",
            "pods",
            "-l",
            "cnpg.io/instanceRole=primary",
            "-o",
            "name",
        ],
    )
    .await?;
    let primary = primary
        .lines()
        .next()
        .with_context(|| format!("{namespace} has no primary database"))?;
    let args = [
        "-n",
        namespace,
        "exec",
        "-i",
        primary,
        "-c",
        "postgres",
        "--",
        "psql",
        "-qAt",
        "-v",
        "ON_ERROR_STOP=1",
        "-d",
        database,
    ];
    kubectl_stdin(context, &args, sql).await
}

/// The value of cookie `name` that `answer` sets.
fn cookie(answer: &reqwest::Response, name: &str) -> Option<String> {
    answer
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next()?.split_once('='))
        .find(|(n, v)| *n == name && !v.is_empty())
        .map(|(_, v)| v.to_string())
}

fn location(answer: &reqwest::Response) -> Result<String> {
    answer
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|l| l.to_str().ok())
        .map(String::from)
        .with_context(|| format!("{} sent us nowhere ({})", answer.url(), answer.status()))
}

/// IAM and the console's API on the cluster.
struct Site {
    context: String,
    http: reqwest::Client,
    api: String,
    /// Where IAM's database is.
    iam: &'static str,
}

/// The throwaway account, logged in.
struct Account {
    id: String,
    name: String,
    /// Its session at the console's API.
    session: String,
}

impl Site {
    async fn find(context: &str) -> Result<Self> {
        Ok(Self {
            context: context.into(),
            http: http()?,
            api: env_of(
                context,
                "console",
                "statefulset/api",
                "UZCODE_AGENT_PUBLIC_URL",
            )
            .await?,
            iam: "iam",
        })
    }

    async fn iam_sql(&self, sql: &str) -> Result<String> {
        psql(&self.context, self.iam, "iam", sql).await
    }

    /// Removes the throwaway accounts there are. The API erases what it
    /// kept of one by itself within a day of IAM no longer having it.
    async fn sweep(&self) -> Result<()> {
        self.iam_sql(&format!(
            "DELETE FROM users WHERE username LIKE '{PREFIX}%' AND email LIKE '{PREFIX}%.invalid';"
        ))
        .await
        .map(|_| ())
    }

    /// Makes an account nobody gave anything, and logs it in to the console
    /// the way a browser does. Signing up takes a mailbox for the code, so
    /// the account and its session at IAM are written straight away.
    async fn account(&self) -> Result<Account> {
        let name = format!("{PREFIX}{}", letters(6)?);
        let token = letters(43)?;
        let hash: String = Sha256::digest(token.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let id = self
            .iam_sql(&format!(
                "WITH u AS (INSERT INTO users (id, email, username, created_at)
                   VALUES (gen_random_uuid(), '{name}@example.invalid', '{name}', now())
                   RETURNING id),
                 s AS (INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
                   SELECT '{hash}', id, now(), now() + interval '1 hour' FROM u)
                 SELECT id FROM u;"
            ))
            .await?
            .trim()
            .to_string();
        let start = self
            .http
            .get(format!("{}/auth/login", self.api))
            .send()
            .await?;
        // The API's login cookie, whatever it's called.
        let started: Vec<String> = start
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok()?.split(';').next().map(String::from))
            .collect();
        let at_iam = self
            .http
            .get(location(&start)?)
            .header("Cookie", format!("iam_session={token}"))
            .send()
            .await?;
        let back = location(&at_iam)?;
        if !back.starts_with(&format!("{}/", self.api)) {
            bail!("IAM didn't log {name} in, it sent us to {back}");
        }
        let done = self
            .http
            .get(back)
            .header("Cookie", started.join("; "))
            .send()
            .await?;
        let session = cookie(&done, "uz_session")
            .with_context(|| format!("the console gave {name} no session ({})", done.status()))?;
        Ok(Account { id, name, session })
    }

    /// What the console's API answers `who`.
    async fn ask(
        &self,
        who: &Account,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value)> {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.api))
            .header("Cookie", format!("uz_session={}", who.session));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let answer = request.send().await.with_context(|| path.to_string())?;
        Ok((
            answer.status().as_u16(),
            answer.json().await.unwrap_or(Value::Null),
        ))
    }

    /// The controllers of this cluster the console has, those it could make
    /// a workspace on just now first.
    async fn controllers(&self) -> Result<Vec<String>> {
        let args = ["get", "namespace", "kube-system"];
        let system = kubectl_json(&self.context, &args).await?;
        let id = system["metadata"]["uid"].as_str().unwrap_or_default();
        let hosts = psql(
            &self.context,
            "console",
            "api",
            &format!(
                "SELECT id FROM hosts WHERE cluster_id = '{id}'
                 ORDER BY relay_url IS NULL, last_seen_at DESC LIMIT 5;"
            ),
        )
        .await?;
        Ok(hosts.lines().map(String::from).collect())
    }
}

impl Site {
    /// Asks as `who` for a workspace on each of `hosts`; each has to answer
    /// `expected`.
    async fn ask_for_workspaces(
        &self,
        who: &Account,
        hosts: &[String],
        expected: u16,
        when: &str,
        report: &mut Report,
    ) -> Result<()> {
        for host in hosts {
            let path = format!("/workspaces/{host}/{}", who.name);
            let ask = json!({"user": "outsider"});
            let (status, answer) = self.ask(who, Method::POST, &path, Some(ask)).await?;
            report.check(
                &format!("the console makes it no workspace on the cluster, {when}"),
                status == expected,
                &format!("{status} {}", answer["detail"].as_str().unwrap_or("")),
            );
        }
        Ok(())
    }
}

async fn try_account(site: &Site, parts: &[Part], report: &mut Report) -> Result<()> {
    let account = site.account().await?;
    println!("{}, an account like anyone's who signs up:", account.name);
    if parts.contains(&Part::Api) {
        try_api_server(site, &account, report).await?;
    }
    if parts.contains(&Part::Console) {
        try_console(site, &account, report).await?;
    }
    Ok(())
}

/// Whether the API server's `status` turned the caller down for who it is.
/// Any other answer, a 422 too, means it got past that.
fn turned_down(status: u16) -> bool {
    matches!(status, 401 | 403)
}

async fn try_api_server(site: &Site, account: &Account, report: &mut Report) -> Result<()> {
    let config = kubectl(
        &site.context,
        &["config", "view", "--minify", "--raw", "-o", "json"],
    )
    .await?;
    let config: Value = serde_json::from_str(&config)?;
    let cluster = &config["clusters"][0]["cluster"];
    let server = cluster["server"]
        .as_str()
        .context("the kubeconfig names no API server")?;
    let ca = cluster["certificate-authority-data"]
        .as_str()
        .context("the kubeconfig has no certificate-authority-data")?;
    let ca = base64::engine::general_purpose::STANDARD.decode(ca)?;
    let _ = rustls_graviola::default_provider().install_default();
    let http = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&ca)?])
        .timeout(Duration::from_secs(30))
        .build()?;
    let namespaces = [ci::NAMESPACE, "workspace", "default"];
    for (with, credential) in [
        ("no login", None),
        ("its session", Some(account.session.as_str())),
    ] {
        for ns in namespaces {
            let pod = json!({
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": account.name, "namespace": ns},
                "spec": {"containers": [{"name": "a", "image": "busybox"}]},
            });
            // A dry run is let in, or not, as the real thing, and leaves
            // nothing behind if it is.
            let mut request = http
                .post(format!("{server}/api/v1/namespaces/{ns}/pods?dryRun=All"))
                .json(&pod);
            if let Some(credential) = credential {
                request = request.bearer_auth(credential);
            }
            let status = request
                .send()
                .await
                .context("asking the API server for a pod")?
                .status()
                .as_u16();
            report.check(
                &format!("the API server gives it no pod in {ns}, with {with}"),
                turned_down(status),
                &status.to_string(),
            );
        }
    }
    // It has no way to log in there; were it given one, RBAC says no too.
    let list = kubectl_json(&site.context, &["get", "namespaces"]).await?;
    let all: Vec<&str> = list["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n["metadata"]["name"].as_str())
        .collect();
    let user = format!("{KUBE_USER_PREFIX}{}", account.id);
    let answers = kubectl_stdin(
        &site.context,
        &["create", "-f", "-", "-o", "json"],
        &access_reviews(&user, &all).to_string(),
    )
    .await?;
    let (asked, allowed) = read_reviews(&answers)?;
    report.check(
        "RBAC lets it make nothing that makes a pod, in any namespace",
        allowed.is_empty() && asked == all.len() * POD_MAKERS.len(),
        &if allowed.is_empty() {
            format!("{asked} asked, all denied")
        } else {
            allowed.join(", ")
        },
    );
    Ok(())
}

/// Whether `user`, with the groups anyone logged in has, may create each of
/// [`POD_MAKERS`] in each of `namespaces`.
fn access_reviews(user: &str, namespaces: &[&str]) -> Value {
    let items: Vec<Value> = namespaces
        .iter()
        .flat_map(|ns| {
            POD_MAKERS.iter().map(move |(group, resource)| {
                json!({
                    "apiVersion": "authorization.k8s.io/v1",
                    "kind": "SubjectAccessReview",
                    "spec": {
                        "user": user,
                        "groups": ["system:authenticated"],
                        "resourceAttributes": {
                            "namespace": ns, "verb": "create",
                            "group": group, "resource": resource,
                        },
                    },
                })
            })
        })
        .collect();
    json!({"apiVersion": "v1", "kind": "List", "items": items})
}

/// How many reviews kubectl's answer has, and what was allowed. It prints
/// the objects one after the other, or a list of them.
fn read_reviews(text: &str) -> Result<(usize, Vec<String>)> {
    let mut reviews = Vec::new();
    for value in serde_json::Deserializer::from_str(text).into_iter::<Value>() {
        let value = value.context("reading the access reviews")?;
        match value["items"].as_array() {
            Some(items) => reviews.extend(items.iter().cloned()),
            None => reviews.push(value),
        }
    }
    let allowed = reviews
        .iter()
        // One with no answer isn't a no.
        .filter(|r| r["status"]["allowed"] != false)
        .map(|r| {
            let what = &r["spec"]["resourceAttributes"];
            format!(
                "{} in {}",
                what["resource"].as_str().unwrap_or("?"),
                what["namespace"].as_str().unwrap_or("?")
            )
        })
        .collect();
    Ok((reviews.len(), allowed))
}

async fn try_console(site: &Site, account: &Account, report: &mut Report) -> Result<()> {
    let hosts = site.controllers().await?;
    report.check(
        "the console has controllers of this cluster to ask for",
        !hosts.is_empty(),
        &format!("{} tried", hosts.len()),
    );
    // Whoever signs up has a trial, in which they may make workspaces: on
    // a cluster of their own.
    let (status, seen) = site.ask(account, Method::GET, "/workspaces", None).await?;
    let none = |key: &str| seen[key].as_array().is_some_and(Vec::is_empty);
    report.check(
        "in its trial it sees no cluster, bastion or workspace of the owner's",
        status == 200 && none("clusters") && none("bastions") && none("workspaces"),
        &format!("GET /workspaces: {status}"),
    );
    site.ask_for_workspaces(account, &hosts, 404, "in its trial", report)
        .await?;
    // And once that's over: an account that holds nothing.
    site.iam_sql(&format!(
        "DELETE FROM user_roles WHERE user_id = '{}';",
        account.id
    ))
    .await?;
    let started = Instant::now();
    while site.ask(account, Method::GET, "/workspaces", None).await?.0 == 200 {
        if started.elapsed() > GRANT_WAIT {
            bail!(
                "the console never heard that the trial of {} is over",
                account.name
            );
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    site.ask_for_workspaces(account, &hosts, 403, "holding nothing", report)
        .await?;
    let pods = kubectl(&site.context, &["get", "pods", "-A", "-o", "name"]).await?;
    report.check(
        "no pod is named after it",
        !pods.contains(&account.name),
        "every namespace",
    );
    Ok(())
}

/// Forgejo and `uz ci` on the cluster.
struct Forge {
    context: String,
    http: reqwest::Client,
    url: String,
    /// The token of `uz ci`'s account, a site admin.
    admin: String,
}

/// A throwaway account of Forgejo.
struct Someone {
    name: String,
    token: String,
}

/// The label the throwaway pool answers to.
const LABEL: &str = "outsider-check";

/// A workflow that runs on `on`, with one job named `job`.
fn workflow(on: &str, job: &str) -> String {
    format!(
        "on: [{on}]\njobs:\n  {job}:\n    runs-on: {LABEL}\n    steps:\n      - run: echo {job} ran\n"
    )
}

/// The ids of the jobs the controller's log says it started a pod for, of
/// repository `scope`.
fn started_jobs(log: &str, scope: &str) -> BTreeSet<i64> {
    log.lines()
        .filter(|l| l.contains(&format!(" of {scope}, runner ")))
        .filter_map(|l| {
            let rest = l.split_once(": started for job ")?.1;
            rest.split_whitespace().next()?.parse().ok()
        })
        .collect()
}

impl Forge {
    async fn find(context: &str) -> Result<Self> {
        let deploy = format!("deployment/{}", ci::CONTROLLER);
        let url = env_of(context, ci::SYSTEM_NAMESPACE, &deploy, "UZ_CI_FORGEJO_URL")
            .await
            .context("this cluster has no `uz ci`")?;
        let secret = kubectl_json(
            context,
            &[
                "-n",
                ci::SYSTEM_NAMESPACE,
                "get",
                "secret",
                ci::TOKEN_SECRET,
            ],
        )
        .await?;
        Ok(Self {
            context: context.into(),
            http: http()?,
            url,
            admin: crate::fs::secret_field(&secret, "token")?.trim().into(),
        })
    }

    /// Calls Forgejo's API with `token`; the status and the answer.
    async fn call(
        &self,
        token: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value)> {
        let mut request = self
            .http
            .request(method.clone(), format!("{}/api/v1{path}", self.url))
            .header("Authorization", format!("token {token}"));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let answer = request
            .send()
            .await
            .with_context(|| format!("{method} {path}"))?;
        let status = answer.status().as_u16();
        let text = answer.text().await?;
        let answer = serde_json::from_str(&text).unwrap_or(Value::String(text));
        Ok((status, answer))
    }

    async fn ok(
        &self,
        token: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value> {
        let (status, answer) = self.call(token, method.clone(), path, body).await?;
        if !(200..300).contains(&status) {
            bail!("{method} {path}: {status} {answer}");
        }
        Ok(answer)
    }

    /// Runs `forgejo ARGS` in the Forgejo pod.
    async fn cli(&self, args: &[&str]) -> Result<String> {
        let mut all = vec![
            "-n",
            "forgejo",
            "exec",
            "deploy/forgejo",
            "-c",
            "forgejo",
            "--",
            "forgejo",
        ];
        all.extend(args);
        kubectl(&self.context, &all).await
    }

    async fn someone(&self, name: &str) -> Result<Someone> {
        let email = format!("{name}@example.invalid");
        self.cli(&[
            "admin",
            "user",
            "create",
            "--username",
            name,
            "--email",
            &email,
            "--random-password",
            "--must-change-password=false",
        ])
        .await?;
        let out = self
            .cli(&[
                "admin",
                "user",
                "generate-access-token",
                "--username",
                name,
                "--token-name",
                "check",
                "--scopes",
                "write:repository,write:issue,write:user",
                "--raw",
            ])
            .await?;
        let token = out
            .lines()
            .map(str::trim)
            .rfind(|l| !l.is_empty())
            .context("Forgejo gave no token")?;
        Ok(Someone {
            name: name.into(),
            token: token.into(),
        })
    }

    async fn pools(&self) -> Result<Pools> {
        let config = kubectl_json(
            &self.context,
            &[
                "-n",
                ci::SYSTEM_NAMESPACE,
                "get",
                "configmap",
                ci::POOLS_CONFIG,
            ],
        )
        .await?;
        ci::pools_from_config(&config)
    }

    async fn write_pools(&self, pools: &Pools) -> Result<()> {
        let config = ci::pools_config(pools).to_string();
        kubectl_stdin(&self.context, &["apply", "-f", "-"], &config)
            .await
            .map(|_| ())
    }

    /// Removes every pool, repository, organization and account this makes.
    async fn sweep(&self) -> Result<()> {
        let mut pools = self.pools().await?;
        let ours: Vec<String> = pools
            .keys()
            .filter(|n| n.starts_with(PREFIX))
            .cloned()
            .collect();
        for name in &ours {
            pools.remove(name);
        }
        if !ours.is_empty() {
            self.write_pools(&pools).await?;
        }
        let (_, found) = self
            .call(
                &self.admin,
                Method::GET,
                &format!("/repos/search?q={PREFIX}&limit=50"),
                None,
            )
            .await?;
        // The forks go with their accounts.
        let mut orgs: BTreeSet<String> = ours.into_iter().collect();
        for repo in found["data"].as_array().into_iter().flatten() {
            let owner = repo["owner"]["login"].as_str().unwrap_or_default();
            if owner.starts_with(PREFIX) && repo["fork"] == false {
                orgs.insert(owner.into());
            }
        }
        for org in orgs {
            for path in [format!("/repos/{org}/{REPO}"), format!("/orgs/{org}")] {
                let (status, answer) = self.call(&self.admin, Method::DELETE, &path, None).await?;
                if status != 404 && !(200..300).contains(&status) {
                    bail!("DELETE {path}: {status} {answer}");
                }
            }
        }
        let users = self.cli(&["admin", "user", "list"]).await?;
        for name in users
            .lines()
            .filter_map(|l| l.split_whitespace().nth(1))
            .filter(|n| n.starts_with(PREFIX))
        {
            self.cli(&["admin", "user", "delete", "--purge", "--username", name])
                .await?;
        }
        Ok(())
    }

    /// Puts `text` in `path` of `repo` as `who`, on `branch`, made from
    /// `from` when that's given.
    async fn commit(
        &self,
        who: &Someone,
        repo: &str,
        (branch, from): (&str, Option<&str>),
        path: &str,
        text: &str,
    ) -> Result<()> {
        let encoded = base64::engine::general_purpose::STANDARD.encode(text);
        let mut body = json!({"content": encoded, "message": format!("{} by {}", path, who.name)});
        match from {
            Some(from) => {
                body["branch"] = json!(from);
                body["new_branch"] = json!(branch);
            }
            None => body["branch"] = json!(branch),
        }
        self.ok(
            &who.token,
            Method::POST,
            &format!("/repos/{repo}/contents/{path}"),
            Some(body),
        )
        .await
        .map(|_| ())
    }

    /// The runs of `repo`, by their number there.
    async fn runs(&self, repo: &str) -> Result<BTreeMap<i64, Value>> {
        let path = format!("/repos/{repo}/actions/runs?limit=50");
        let list = self.ok(&self.admin, Method::GET, &path, None).await?;
        Ok(list["workflow_runs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| Some((r["index_in_repo"].as_i64()?, r.clone())))
            .collect())
    }

    /// Waits for a run of `repo` that isn't in `old` and that `wanted`
    /// takes, to be done; its number and the run, done or not after `wait`.
    async fn done(
        &self,
        repo: &str,
        old: &BTreeSet<i64>,
        wait: Duration,
        wanted: impl Fn(&Value) -> bool,
    ) -> Result<Option<(i64, Value)>> {
        let started = Instant::now();
        loop {
            let found = self
                .runs(repo)
                .await?
                .into_iter()
                .find(|(index, run)| !old.contains(index) && wanted(run));
            let over = started.elapsed() > wait;
            match found {
                Some((index, run)) if over || is_done(&run) => return Ok(Some((index, run))),
                None if over => return Ok(None),
                _ => tokio::time::sleep(Duration::from_secs(3)).await,
            }
        }
    }

    /// The jobs of run `index`, and the log of the first, as its page has
    /// them for anyone.
    async fn page(&self, repo: &str, index: i64) -> Result<(Vec<i64>, String)> {
        let forgejo = ci::forgejo::Forgejo::new(&self.url, "")?;
        let (jobs, _) = forgejo
            .jobs_of_run(repo, index)
            .await?
            .with_context(|| format!("run {index} of {repo} has no page"))?;
        let log = self
            .http
            .get(format!(
                "{}/{repo}/actions/runs/{index}/jobs/0/attempt/1/logs",
                self.url
            ))
            .send()
            .await?
            .text()
            .await?;
        Ok((jobs, log))
    }

    /// An insider's push has to run its job; the ids of its jobs.
    async fn insider_pushes(
        &self,
        report: &mut Report,
        who: &Someone,
        repo: &str,
        path: &str,
        text: &str,
        what: &str,
    ) -> Result<Vec<i64>> {
        let old = self.runs(repo).await?.into_keys().collect();
        self.commit(who, repo, ("main", None), path, text).await?;
        let run = self
            .done(repo, &old, JOB_WAIT, |r| r["trigger_event"] == "push")
            .await?;
        let status = run.as_ref().and_then(|(_, r)| r["status"].as_str());
        report.check(what, status == Some("success"), status.unwrap_or("no run"));
        match run {
            Some((index, _)) => Ok(self.page(repo, index).await?.0),
            None => Ok(Vec::new()),
        }
    }

    /// The fork's run that `wanted` takes has to be refused by the
    /// controller, saying so in its log.
    async fn refused(
        &self,
        report: &mut Report,
        repo: &str,
        old: &BTreeSet<i64>,
        what: &str,
        wanted: impl Fn(&Value) -> bool,
    ) -> Result<()> {
        let of_fork = |r: &Value| r["is_fork_pull_request"] == true && wanted(r);
        let run = self.done(repo, old, REFUSAL_WAIT, of_fork).await?;
        let Some((index, run)) = run else {
            report.check(what, false, "Forgejo made no run to refuse");
            return Ok(());
        };
        let status = run["status"].as_str().unwrap_or("?");
        let (_, log) = self.page(repo, index).await?;
        let said = log
            .lines()
            .find(|l| l.contains("uz ci doesn't run this job"));
        report.check(
            what,
            status == "failure" && said.is_some_and(|l| l.contains("from a fork")),
            &format!("{status}: {}", said.unwrap_or("nothing in its log")),
        );
        Ok(())
    }

    async fn try_ci(&self, report: &mut Report) -> Result<()> {
        let tag = letters(6)?;
        let org = format!("{PREFIX}{tag}");
        let repo = format!("{org}/{REPO}");
        println!("{repo}, a throwaway repository in Forgejo, and a pull request from a fork:");
        let since = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        // A public repository: that's what a stranger sees and forks.
        let admin = self.admin.as_str();
        let new = json!({"username": org, "visibility": "public"});
        self.ok(admin, Method::POST, "/orgs", Some(new)).await?;
        let new = json!({"name": REPO, "auto_init": true, "default_branch": "main"});
        self.ok(
            admin,
            Method::POST,
            &format!("/orgs/{org}/repos"),
            Some(new),
        )
        .await?;
        let open = json!({"private": false, "has_actions": true, "has_pull_requests": true});
        self.ok(admin, Method::PATCH, &format!("/repos/{repo}"), Some(open))
            .await?;
        let insider = self.someone(&format!("{org}-in")).await?;
        let outsider = self.someone(&format!("{org}-out")).await?;
        let write = json!({"permission": "write"});
        let member = |who: &Someone| format!("/repos/{repo}/collaborators/{}", who.name);
        self.ok(admin, Method::PUT, &member(&insider), Some(write.clone()))
            .await?;

        let mut pools = self.pools().await?;
        let image = pools
            .values()
            .find_map(|p| p.labels.values().next().cloned())
            .context("`uz ci` has no pool to take an image from")?;
        pools.insert(
            org.clone(),
            Pool {
                scope: repo.clone(),
                labels: BTreeMap::from([(LABEL.to_string(), image)]),
                max: 2,
                cpu: None,
                memory: None,
                timeout: "10m".into(),
                cache: false,
            },
        );
        self.write_pools(&pools).await?;

        // The insider's workflow, which a pull request starts too, from the
        // repository's own copy and without waiting for an approval.
        let mut own = self
            .insider_pushes(
                report,
                &insider,
                &repo,
                ".forgejo/workflows/own.yaml",
                &workflow("push, pull_request_target", "insider"),
                "an insider's push runs its job",
            )
            .await?;

        // The outsider's own workflow, from their own fork.
        let old: BTreeSet<i64> = self.runs(&repo).await?.into_keys().collect();
        let fork = format!("{}/{REPO}", outsider.name);
        self.ok(
            &outsider.token,
            Method::POST,
            &format!("/repos/{repo}/forks"),
            Some(json!({})),
        )
        .await?;
        let theirs = ".forgejo/workflows/theirs.yaml";
        let text = workflow("pull_request", "outsider");
        self.commit(&outsider, &fork, ("mine", Some("main")), theirs, &text)
            .await?;
        let pull = json!({
            "title": "Let me in", "base": "main", "head": format!("{}:mine", outsider.name),
        });
        self.ok(
            &outsider.token,
            Method::POST,
            &format!("/repos/{repo}/pulls"),
            Some(pull),
        )
        .await?;
        self.refused(
            report,
            &repo,
            &old,
            "a job a fork's pull request starts gets no pod",
            |r| r["trigger_event"] == "pull_request_target",
        )
        .await?;

        // Forgejo holds the outsider's own workflow for an approval. It's
        // told to trust them, as an approval does, and they push again.
        let old: BTreeSet<i64> = self.runs(&repo).await?.into_keys().collect();
        self.ok(admin, Method::PUT, &member(&outsider), Some(write))
            .await?;
        self.commit(&outsider, &fork, ("mine", None), "more", "more\n")
            .await?;
        self.refused(
            report,
            &repo,
            &old,
            "a workflow of the fork's own gets no pod, trusted by the forge",
            |r| r["trigger_event"] == "pull_request" && r["need_approval"] == false,
        )
        .await?;

        // With the fork's runs still about, an insider's push runs as ever.
        own.extend(
            self.insider_pushes(
                report,
                &insider,
                &repo,
                "more",
                "more\n",
                "an insider's push runs its job, beside the fork's",
            )
            .await?,
        );

        // The controller's own word on what got a pod.
        let log = kubectl(
            &self.context,
            &[
                "-n",
                ci::SYSTEM_NAMESPACE,
                "logs",
                &format!("deployment/{}", ci::CONTROLLER),
                &format!("--since-time={since}"),
            ],
        )
        .await?;
        let started = started_jobs(&log, &repo);
        report.check(
            "only the insider's jobs got a pod",
            !own.is_empty() && started == own.iter().copied().collect(),
            &format!("pods for jobs {started:?}, the insider's are {own:?}"),
        );
        Ok(())
    }
}

/// The throwaway repository.
const REPO: &str = "app";

fn is_done(run: &Value) -> bool {
    matches!(
        run["status"].as_str(),
        Some("success" | "failure" | "cancelled" | "skipped")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_refusal_counts_as_one() {
        assert!(turned_down(401) && turned_down(403));
        // Let in, whatever came of it then.
        for status in [200, 201, 400, 409, 422, 500, 503] {
            assert!(!turned_down(status), "{status}");
        }
    }

    #[test]
    fn reads_what_rbac_says() {
        let asked = access_reviews("uzcode:1", &["a", "b"]);
        assert_eq!(asked["items"].as_array().unwrap().len(), 12);
        let review = |ns: &str, status: Value| {
            json!({"spec": {"resourceAttributes": {"namespace": ns, "resource": "pods"}},
                   "status": status})
        };
        let text = format!(
            "{}\n{}\n{}",
            review("a", json!({"allowed": false})),
            review("b", json!({"allowed": true})),
            review("c", json!({}))
        );
        let (n, allowed) = read_reviews(&text).unwrap();
        assert_eq!(n, 3);
        assert_eq!(allowed, ["pods in b", "pods in c"]);
        let list = json!({"items": [review("a", json!({"allowed": false}))]}).to_string();
        assert_eq!(read_reviews(&list).unwrap(), (1, vec![]));
    }

    #[test]
    fn reads_which_jobs_got_a_pod() {
        let log = "ci-x-7-1: started for job 7 (a b) of o/app, runner 3\n\
                   pool x: job 8 (c): refused, it comes from a pull request from a fork\n\
                   ci-y-9-1: started for job 9 (d) of other, runner 4\n";
        assert_eq!(started_jobs(log, "o/app"), BTreeSet::from([7]));
        assert!(started_jobs(log, "o").is_empty());
    }

    #[test]
    fn reads_the_clusters_settings() {
        let w = json!({"spec": {"template": {"spec": {"containers": [
            {"name": "gate"},
            {"env": [{"name": "A", "valueFrom": {}}, {"name": "B", "value": "https://b/"}]},
        ]}}}});
        assert_eq!(find_env(&w, "B").unwrap(), "https://b");
        assert!(find_env(&w, "A").is_none());
        // A pool of this name, and the names around it, hold together.
        let name = format!("{PREFIX}{}", letters(6).unwrap());
        ci::check_pool_name(&name).unwrap();
        assert!(name.len() + "-out".len() <= 39);
        let w: Value = serde_yaml::from_str(&workflow("push", "a")).unwrap();
        assert_eq!(w["jobs"]["a"]["runs-on"], LABEL);
    }
}
