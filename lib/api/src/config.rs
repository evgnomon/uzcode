// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Settings, read from `UZCODE_AGENT_*` environment variables (and a `.env`
//! file in the working directory, which never overrides the environment).

use std::collections::BTreeMap;
use std::env;

use anyhow::{Context, Result, bail};

/// The mail account the board's mail goes out from.
#[derive(Debug, Clone)]
pub struct Smtp {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
}

/// How mail goes out.
#[derive(Debug, Clone)]
pub enum Mail {
    /// It doesn't: there's no account to send from.
    Off,
    Smtp(Smtp),
    /// Kept in memory, for the tests.
    #[cfg(test)]
    Memory(crate::work_mail::Shared),
}

#[derive(Debug, Clone)]
pub struct Settings {
    // -- Instance identity -------------------------------------------------
    // Name of *this* API instance, e.g. "api-1" or "worker-1". Required: the
    // process refuses to start without it, because a task's assignee is a
    // node name (see `schema::TASKS`) — and the assignee is also the task's
    // address, the key `tasks` is partitioned on. An unnamed instance could
    // neither claim work nor say where its work is stored, so running one
    // would silently strand tasks.
    pub node_name: String,

    // What `/version` says: the image's own (see the Containerfile), from the
    // commit it was built at; `dev` for one that wasn't.
    pub version: String,

    // Address the HTTP server listens on.
    pub bind: String,

    // Where the other instances reach this one, e.g. http://10.42.0.7:8000:
    // a shell opened on one instance goes to the one its host's relay
    // socket is on. Unset, it is this pod's own address and `bind`'s port.
    pub internal_url: Option<String>,

    pub cors_origins: Vec<String>,

    // -- The console -------------------------------------------------------
    // Where the console's pages are, e.g. https://uzcode.ai. Its pages call
    // this API straight from the browser, so it is always an allowed origin.
    pub console_url: String,
    // The domain the session cookie is set for, e.g. `uzcode.ai`, so the
    // console's own server sees it too; unset, it stays with this host.
    pub cookie_domain: Option<String>,
    // Where this API is for the world, e.g. https://api.uzcode.ai: where
    // IAM sends a login back to, and the issuer of the admin shells' ID
    // tokens for the clusters (#140). Unset, it is `api.` in front of an
    // https:// console's host.
    pub public_url: String,

    // -- Identity ------------------------------------------------------------
    // iam.clusterlean.com, where identities live and log in (#171, see
    // `identity`). Unset, it is https://iam.clusterlean.com for an https://
    // console, else `make -C lib/iam run`'s http://localhost:8100.
    pub iam_url: String,
    // The OpenID Connect client the console logs in as, and its secret (a
    // key of IAM's iam/oidc-clients secret; the console's kube role keeps
    // both).
    pub iam_client_id: String,
    pub iam_client_secret: String,
    // The public clients of programs people run on their own machines
    // whose access tokens the API takes too, comma-separated: `uz work`'s
    // `uz-work` (#222) and `uz kube login`'s `uz-kube` (#153) unless set;
    // empty takes none.
    pub iam_cli_clients: Vec<String>,
    // How long what IAM says an identity holds is kept before it's asked
    // again: how long a grant taken away may still count.
    pub iam_cache_seconds: u64,

    // -- The forge ---------------------------------------------------------
    // Where work packages label their linked issues with their state (#224):
    // Forgejo's address, e.g. https://git.clusterlean.com, and the token of
    // the account that labels. Unless both are set, nothing is reflected.
    pub forgejo_url: Option<String>,
    pub forgejo_token: Option<String>,
    // Drive's own account there (`work_forge`): the token of `uz-drive`,
    // which each uz on a package gets, and the one of `uz-work` that lets
    // it into the package's repositories and merges what's accepted, which
    // stays here. Unless both are set, drive has no way to the forge.
    pub forgejo_drive_token: Option<String>,
    pub forgejo_merge_token: Option<String>,
    // `uz-drive`'s other token, for issues only: what drive files and says
    // on one goes through the API, so it stays here too. Unset, drive
    // writes on no issue.
    pub forgejo_issue_token: Option<String>,

    // -- Mail --------------------------------------------------------------
    // The account a parked work package is mailed from to the person who
    // approved it (`work_mail`): SMTP_HOST, SMTP_PORT (465 unless set),
    // SMTP_USER, its address too, and SMTP_PASSWORD. Without a host, a user
    // or a password nothing is mailed.
    pub mail: Mail,

    // The repository whose releases the install script (`GET
    // /hosts/install`) takes uzcoded from: REPO_URL, else uzcode's own.
    pub repo: endpoints::Repo,

    // -- Databases ---------------------------------------------------------
    // Connection string for the **main/first** PostgreSQL instance — the one
    // a null partition key resolves to, and the one holding the
    // `shard_ranges` table that says which instance owns which virtual
    // shards. The SQLAlchemy spelling `postgresql+asyncpg://` is accepted
    // for compatibility with existing deployments.
    pub database_url: String,

    // The *other* database instances, keyed by partition key, as
    // "host:port/database" — e.g. {"b": "postgres-2:5432/uzcode_agent"}.
    // Every shard runs the identical schema under the identical role, so
    // the driver and credentials are reused from `database_url`. This is
    // bootstrap configuration: it is what the `shard_ranges` table on the
    // main database is seeded from the *first* time a deployment boots and
    // what migrations are applied to. At runtime, resolution reads that
    // table, not this setting.
    pub shards: BTreeMap<String, String>,

    // Used to encrypt per-user secrets (e.g. Hetzner API tokens) at rest.
    // Change this in production and keep it stable, rotating it invalidates
    // every stored secret.
    pub secret_key: String,
}

/// The IAM a console logs in at when `IAM_URL` doesn't say: its own
/// company's, next to it on its domain (`https://iam.<domain>`), never
/// iam.clusterlean.com by default (ADR-0004, #205); a local IAM for a
/// console on http://.
fn default_iam_url(console_url: &str) -> String {
    match console_url.strip_prefix("https://") {
        Some(host) => {
            let host = host.split(['/', ':']).next().unwrap_or(host);
            let domain = match host.matches('.').count() {
                0 | 1 => host,
                _ => host.split_once('.').map_or(host, |(_, d)| d),
            };
            format!("https://iam.{domain}")
        }
        None => "http://localhost:8100".to_string(),
    }
}

impl Settings {
    /// Cookies only travel over HTTPS once the console is on it.
    pub fn secure_cookies(&self) -> bool {
        self.console_url.starts_with("https://")
    }
}

const PREFIX: &str = "UZCODE_AGENT_";

fn var(name: &str) -> Option<String> {
    env::var(format!("{PREFIX}{name}")).ok()
}

fn non_empty(name: &str) -> Option<String> {
    var(name).filter(|value| !value.trim().is_empty())
}

fn parse_json<T: serde::de::DeserializeOwned>(name: &str, default: T) -> Result<T> {
    match non_empty(name) {
        None => Ok(default),
        Some(raw) => serde_json::from_str(&raw)
            .with_context(|| format!("{PREFIX}{name} must be JSON, got {raw:?}")),
    }
}

impl Settings {
    /// Refuse to serve without a name. Enforced as non-empty rather than
    /// merely present, because UZCODE_AGENT_NODE_NAME="" would otherwise
    /// be just as unusable as an absent one: every such node's tasks would
    /// be assigned to "" and would all hash to the same bucket, so the
    /// nodes would sweep each other's work.
    pub fn require_node_name(&self) -> Result<()> {
        if self.node_name.is_empty() {
            bail!(
                "UZCODE_AGENT_NODE_NAME must be set to a non-empty node name, e.g. 'api-1'. \
                 A task's assignee is a node name and is what addresses the task, so an \
                 unnamed node could neither claim work nor find it again."
            );
        }
        Ok(())
    }

    pub fn from_env() -> Result<Self> {
        // Values already in the environment win over the file.
        let _ = dotenvy::from_filename(".env");

        // Only serving needs it (see `require_node_name`); `migrate` runs
        // without one.
        let node_name = var("NODE_NAME").unwrap_or_default().trim().to_string();

        let console_url = non_empty("CONSOLE_URL")
            .unwrap_or_else(|| "http://localhost:8080".to_string())
            .trim_end_matches('/')
            .to_string();
        let public_url = non_empty("PUBLIC_URL")
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .unwrap_or_else(|| match console_url.strip_prefix("https://") {
                Some(host) => format!("https://api.{host}"),
                None => "http://localhost:8000".to_string(),
            });
        let iam_url = non_empty("IAM_URL")
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .unwrap_or_else(|| default_iam_url(&console_url));
        Ok(Self {
            console_url,
            public_url,
            iam_url,
            iam_client_id: non_empty("IAM_CLIENT_ID")
                .unwrap_or_else(|| "uzcode-console".to_string()),
            iam_client_secret: var("IAM_CLIENT_SECRET").unwrap_or_default(),
            iam_cli_clients: var("IAM_CLI_CLIENTS")
                .unwrap_or_else(|| "uz-work,uz-kube".to_string())
                .split(',')
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(str::to_string)
                .collect(),
            iam_cache_seconds: non_empty("IAM_CACHE_SECONDS")
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(60),
            cookie_domain: non_empty("COOKIE_DOMAIN"),
            forgejo_url: non_empty("FORGEJO_URL")
                .map(|u| u.trim().trim_end_matches('/').to_string()),
            forgejo_token: non_empty("FORGEJO_TOKEN").map(|t| t.trim().to_string()),
            forgejo_drive_token: non_empty("FORGEJO_DRIVE_TOKEN").map(|t| t.trim().to_string()),
            forgejo_merge_token: non_empty("FORGEJO_MERGE_TOKEN").map(|t| t.trim().to_string()),
            forgejo_issue_token: non_empty("FORGEJO_ISSUE_TOKEN").map(|t| t.trim().to_string()),
            mail: match (
                non_empty("SMTP_HOST"),
                non_empty("SMTP_USER"),
                non_empty("SMTP_PASSWORD"),
            ) {
                (Some(host), Some(user), Some(password)) => Mail::Smtp(Smtp {
                    host,
                    port: match non_empty("SMTP_PORT") {
                        Some(port) => port
                            .trim()
                            .parse()
                            .with_context(|| format!("{PREFIX}SMTP_PORT is no port: {port:?}"))?,
                        None => 465,
                    },
                    user,
                    password,
                }),
                _ => Mail::Off,
            },
            repo: match non_empty("REPO_URL") {
                Some(url) => endpoints::Repo::parse(&url)
                    .with_context(|| format!("reading {PREFIX}REPO_URL"))?,
                None => endpoints::Repo::default(),
            },
            node_name,
            version: non_empty("VERSION").unwrap_or_else(|| "dev".to_string()),
            bind: non_empty("BIND").unwrap_or_else(|| "0.0.0.0:8000".to_string()),
            internal_url: non_empty("INTERNAL_URL").map(|u| u.trim_end_matches('/').to_string()),
            cors_origins: parse_json(
                "CORS_ORIGINS",
                vec![
                    "http://localhost:5173".to_string(),
                    "http://127.0.0.1:5173".to_string(),
                ],
            )?,
            database_url: non_empty("DATABASE_URL").unwrap_or_else(|| {
                "postgresql://uzcode_agent:uzcode_agent@localhost:5432/uzcode_agent".to_string()
            }),
            shards: parse_json("SHARDS", BTreeMap::new())?,
            secret_key: var("SECRET_KEY")
                .unwrap_or_else(|| "dev-insecure-secret-key-change-me".to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::default_iam_url;

    /// A console logs in at its own company's IAM, never at ours by
    /// default (#205).
    #[test]
    fn the_default_iam_is_the_consoles_own() {
        assert_eq!(
            default_iam_url("https://uzcode.ai"),
            "https://iam.uzcode.ai"
        );
        assert_eq!(
            default_iam_url("https://console.mycompany.com"),
            "https://iam.mycompany.com"
        );
        assert_eq!(
            default_iam_url("http://localhost:8080"),
            "http://localhost:8100"
        );
    }
}
