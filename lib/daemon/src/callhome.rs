// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Calling home: the host registering itself with uzcode.ai (or your
//! own uzcode API) and saying it's alive every few minutes, so it shows
//! up in the console with its version and how each module is doing.
//!
//! It is opt-in. `uz daemon install`, given a uzcode.ai API key, asks
//! the API for a one-time enrollment token and delivers it as the bundle's
//! `callhome` section ([`Settings`], written to [`SETTINGS_PATH`]). The
//! daemon's callhome module ([`crate::daemon::callhome`]) registers with
//! it, keeps the host's own secret in [`STATE_PATH`] and drops the token.
//! The user's API key never goes on the host.
//!
//! What a host sends: its hostname, a hash of its
//! machine id (so the same machine registering again is the same host, not
//! the id itself), the daemon's version, the architecture, the OS's name,
//! the uptime and each module's `ok` or error; a Kubernetes controller adds
//! its cluster's id and the workspaces on it (name, state, user, image).
//! Nothing from the mesh, the firewall or Kubernetes' config.
//!
//! What a host may get back: a host enrolled for a cluster of its own
//! (#145) gets its kube settings with the registration and every
//! heartbeat ([`Registered::kube`]), which the callhome module puts in
//! place when the host has none. The API keeps them, so the host never
//! holds the only copy.

use std::fs;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::error::{Context, Result};

/// Where the enrollment token waits for the daemon to register with it.
pub const SETTINGS_PATH: &str = "/etc/uz/callhome.toml";
/// Where the daemon keeps the host's id and secret once registered.
pub const STATE_DIR: &str = "/var/lib/uzcode";
pub const STATE_PATH: &str = "/var/lib/uzcode/callhome.toml";

/// The uzcode API hosts call home to unless told otherwise.
pub const DEFAULT_ENDPOINT: &str = "https://api.uzcode.ai";

/// What `uz daemon install` delivers: where to call and the token to
/// register with.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    pub endpoint: String,
    pub token: String,
    /// What the host is listed as; empty (as `uz daemon register` and a
    /// group's join bundle leave it) for its hostname.
    #[serde(default)]
    pub name: String,
}

impl Settings {
    /// The settings at `path`, if a token is waiting there.
    pub fn load(path: &str) -> Result<Option<Settings>> {
        let Some(body) = read(path)? else {
            return Ok(None);
        };
        let settings: Settings = toml::from_str(&body).with_ctx(|| format!("parse {path}"))?;
        Ok(Some(settings).filter(|s| !s.token.is_empty()))
    }

    pub fn encode(&self) -> Result<String> {
        let body = toml::to_string(self).ctx("encode callhome settings")?;
        Ok(format!(
            "# Written by `uz daemon install`: a one-time token for the uzcode daemon\n\
             # to register this host with. The daemon removes it once it has.\n\n{body}"
        ))
    }
}

/// Put the delivered settings in place; whether anything changed.
pub fn accept(settings: &Settings) -> Result<bool> {
    crate::daemon::host::put(SETTINGS_PATH, settings.encode()?.as_bytes(), 0o600)
}

/// A registered host: who it is, and the secret it calls with.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub endpoint: String,
    pub id: String,
    pub secret: String,
    /// How often the API wants to hear from the host.
    pub heartbeat_seconds: u64,
}

impl State {
    pub fn load(path: &str) -> Result<Option<State>> {
        let Some(body) = read(path)? else {
            return Ok(None);
        };
        let state: State = toml::from_str(&body).with_ctx(|| format!("parse {path}"))?;
        Ok(Some(state).filter(|s| !s.secret.is_empty()))
    }

    pub fn encode(&self) -> Result<String> {
        let body = toml::to_string(self).ctx("encode callhome state")?;
        Ok(format!(
            "# The uzcode daemon's registration with {}. Remove the host in the\n\
             # console (or this file) to stop it calling home.\n\n{body}",
            self.endpoint
        ))
    }

    /// The heartbeat interval, kept between a minute and an hour whatever
    /// the API says.
    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.heartbeat_seconds.clamp(60, 3600))
    }
}

fn read(path: &str) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(body) => Ok(Some(body)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => bail!("read {path}: {e}"),
    }
}

/// What the host says about itself when it registers.
#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    pub name: String,
    pub machine_id: String,
    pub version: String,
    pub arch: String,
    pub os: String,
}

impl Facts {
    /// This host's facts; `name` is what it is listed as, the hostname
    /// when that is empty.
    pub fn gather(name: &str) -> Result<Facts> {
        let machine_id = ["/etc/machine-id", "/var/lib/dbus/machine-id"]
            .iter()
            .find_map(|p| fs::read_to_string(p).ok())
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
            .ok_or_else(|| err!("no /etc/machine-id to tell this host apart by"))?;
        let name = match name.trim() {
            "" => fs::read_to_string("/proc/sys/kernel/hostname")
                .unwrap_or_default()
                .trim()
                .to_string(),
            name => name.to_string(),
        };
        Ok(Facts {
            name,
            machine_id: hashed_machine_id(&machine_id),
            version: env!("UZCODE_VERSION").to_string(),
            arch: std::env::consts::ARCH.to_string(),
            os: fs::read_to_string("/etc/os-release")
                .map(|body| os_name(&body))
                .unwrap_or_default(),
        })
    }
}

/// The machine id as it leaves the host: hashed, so the API can tell a
/// machine registering again from a new one without learning the id.
fn hashed_machine_id(id: &str) -> String {
    Sha256::digest(format!("uzcode:{id}").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `PRETTY_NAME` from os-release, else `NAME`.
fn os_name(os_release: &str) -> String {
    let field = |key: &str| {
        os_release.lines().find_map(|line| {
            let value = line.strip_prefix(key)?.strip_prefix('=')?;
            Some(value.trim().trim_matches('"').to_string())
        })
    };
    field("PRETTY_NAME")
        .or_else(|| field("NAME"))
        .unwrap_or_default()
}

/// Seconds since the host booted.
pub fn uptime() -> Option<i64> {
    let body = fs::read_to_string("/proc/uptime").ok()?;
    let secs: f64 = body.split_whitespace().next()?.parse().ok()?;
    Some(secs as i64)
}

/// An HTTP client for the uzcode API, on the TLS provider this CPU can
/// run (see [`crate::tls`]).
pub fn client() -> Result<reqwest::blocking::Client> {
    crate::tls::install();
    reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("uzcoded/", env!("UZCODE_VERSION")))
        .build()
        .ctx("make an HTTP client")
}

/// How a call to the API went.
pub enum Answer<T> {
    Ok(T),
    /// The API turned the credential down (401): an enrollment token that
    /// was used or ran out, or a host that was removed.
    Refused(String),
}

fn url(endpoint: &str, path: &str) -> String {
    format!("{}{path}", endpoint.trim_end_matches('/'))
}

/// POST `body` and read the JSON answer; a 401 is [`Answer::Refused`].
fn post(
    client: &reqwest::blocking::Client,
    url: &str,
    auth: (&str, &str),
    body: &Value,
) -> Result<Answer<Value>> {
    let response = client
        .post(url)
        .header(auth.0, auth.1)
        .json(body)
        .send()
        .with_ctx(|| format!("reach {url}"))?;
    let status = response.status();
    let answer: Value = response.json().unwrap_or(Value::Null);
    let detail = answer["detail"].as_str().unwrap_or_default().to_string();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        return Ok(Answer::Refused(detail));
    }
    if status == reqwest::StatusCode::FORBIDDEN
        && let Some(missing) = answer["missing"].as_str()
    {
        bail!(
            "{url}: the API key hasn't got the permission {missing} (403): make a key with \
             {missing} on your account page at uzcode.ai and give it here. {detail}"
        );
    }
    if !status.is_success() {
        bail!("{url}: {status} {detail}");
    }
    Ok(Answer::Ok(answer))
}

/// Control node: a one-time enrollment token for a host, paid for with the
/// user's API key.
pub fn enroll(endpoint: &str, api_key: &str) -> Result<String> {
    let client = client()?;
    match post(
        &client,
        &url(endpoint, "/hosts/enrollments"),
        ("x-api-key", api_key),
        &json!({}),
    )? {
        Answer::Ok(answer) => answer["token"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| err!("{endpoint} gave no enrollment token")),
        Answer::Refused(detail) => bail!("{endpoint} turned the API key down: {detail}"),
    }
}

/// What the API answers a registration or a heartbeat with.
#[derive(Debug, Clone, PartialEq)]
pub struct Registered<T> {
    pub value: T,
    /// The kube settings the API keeps for this host, when it was enrolled
    /// to run a cluster of its own: [`crate::kube::SETTINGS_PATH`]'s, put
    /// in place when the host has none.
    pub kube: Option<crate::kube::Settings>,
}

/// The kube settings in an answer, if it carries any that make sense.
fn kube_of(answer: &Value) -> Option<crate::kube::Settings> {
    let kube = answer.get("kube").filter(|k| !k.is_null())?;
    match serde_json::from_value::<crate::kube::Settings>(kube.clone()) {
        Ok(settings) => match settings.validate() {
            Ok(()) => Some(settings),
            Err(e) => {
                eprintln!("callhome: the API's kube settings don't do: {e}");
                None
            }
        },
        Err(e) => {
            eprintln!("callhome: can't read the API's kube settings: {e}");
            None
        }
    }
}

/// Host: register with the delivered token.
pub fn register(settings: &Settings, facts: &Facts) -> Result<Answer<Registered<State>>> {
    let client = client()?;
    let body = json!({
        "token": settings.token,
        "name": facts.name,
        "machine_id": facts.machine_id,
        "version": facts.version,
        "arch": facts.arch,
        "os": facts.os,
    });
    let answer = post(
        &client,
        &url(&settings.endpoint, "/hosts/register"),
        ("x-uz-host", &facts.name),
        &body,
    )?;
    Ok(match answer {
        Answer::Refused(detail) => Answer::Refused(detail),
        Answer::Ok(answer) => Answer::Ok(Registered {
            value: State {
                endpoint: settings.endpoint.clone(),
                id: answer["id"].as_str().unwrap_or_default().to_string(),
                secret: answer["secret"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| err!("{} gave no host secret", settings.endpoint))?
                    .to_string(),
                heartbeat_seconds: answer["heartbeat_seconds"].as_u64().unwrap_or(300),
            },
            kube: kube_of(&answer),
        }),
    })
}

/// How one module did, for the heartbeat.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ModuleStatus {
    pub name: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Host: say it's alive, with the cluster's id and its workspaces from a
/// controller. The answer is how often the API wants to hear from it, and
/// the host's kube settings if the API keeps any.
pub fn heartbeat(
    state: &State,
    modules: &[ModuleStatus],
    workspaces: Option<(String, Vec<crate::relay::Workspace>)>,
) -> Result<Answer<Registered<u64>>> {
    let client = client()?;
    let mut body = json!({
        "version": env!("UZCODE_VERSION"),
        "uptime_seconds": uptime(),
        "modules": modules,
    });
    if let Some((cluster_id, workspaces)) = workspaces {
        body["cluster_id"] = json!(cluster_id);
        body["workspaces"] = json!(workspaces);
    }
    let auth = format!("Bearer {}", state.secret);
    Ok(
        match post(
            &client,
            &url(&state.endpoint, "/hosts/heartbeat"),
            ("authorization", &auth),
            &body,
        )? {
            Answer::Refused(detail) => Answer::Refused(detail),
            Answer::Ok(answer) => Answer::Ok(Registered {
                value: answer["heartbeat_seconds"]
                    .as_u64()
                    .unwrap_or(state.heartbeat_seconds),
                kube: kube_of(&answer),
            }),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_os_is_its_pretty_name() {
        let body = "NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n";
        assert_eq!(os_name(body), "Debian GNU/Linux 13 (trixie)");
        assert_eq!(os_name("NAME=Alpine\n"), "Alpine");
        assert_eq!(os_name(""), "");
    }

    #[test]
    fn the_machine_id_leaves_hashed() {
        let id = hashed_machine_id("0123456789abcdef0123456789abcdef");
        assert_eq!(id.len(), 64);
        assert!(!id.contains("0123456789abcdef"));
        assert_eq!(id, hashed_machine_id("0123456789abcdef0123456789abcdef"));
    }

    #[test]
    fn settings_and_state_round_trip() {
        let settings = Settings {
            endpoint: DEFAULT_ENDPOINT.into(),
            token: "1a2b.t".into(),
            name: "edge".into(),
        };
        let back: Settings = toml::from_str(&settings.encode().unwrap()).unwrap();
        assert_eq!(back, settings);

        let state = State {
            endpoint: DEFAULT_ENDPOINT.into(),
            id: "id".into(),
            secret: "1a2b.s".into(),
            heartbeat_seconds: 5,
        };
        let back: State = toml::from_str(&state.encode().unwrap()).unwrap();
        assert_eq!(back, state);
        assert_eq!(back.interval(), Duration::from_secs(60));
    }

    /// Against a running uzcode API, when UZ_CALLHOME_TEST_API and
    /// UZ_CALLHOME_TEST_KEY (an API key there) are set; skipped otherwise.
    #[test]
    fn against_a_live_api() {
        let (Ok(endpoint), Ok(key)) = (
            std::env::var("UZ_CALLHOME_TEST_API"),
            std::env::var("UZ_CALLHOME_TEST_KEY"),
        ) else {
            return;
        };
        let settings = Settings {
            token: enroll(&endpoint, &key).unwrap(),
            endpoint: endpoint.clone(),
            name: "e2e".into(),
        };
        let facts = Facts {
            name: "e2e".into(),
            machine_id: hashed_machine_id("e2e"),
            version: env!("UZCODE_VERSION").into(),
            arch: std::env::consts::ARCH.into(),
            os: "test".into(),
        };
        let Answer::Ok(Registered { value: state, .. }) = register(&settings, &facts).unwrap()
        else {
            panic!("a fresh token was turned down");
        };
        assert!(matches!(
            register(&settings, &facts).unwrap(),
            Answer::Refused(_)
        ));
        let modules = [ModuleStatus {
            name: "mesh".into(),
            status: "ok".into(),
            detail: None,
        }];
        let Answer::Ok(Registered { value: seconds, .. }) =
            heartbeat(&state, &modules, None).unwrap()
        else {
            panic!("the new secret was turned down");
        };
        assert!(seconds > 0);

        let removed = client()
            .unwrap()
            .delete(url(&endpoint, &format!("/hosts/{}", state.id)))
            .header("x-api-key", &key)
            .send()
            .unwrap();
        assert!(removed.status().is_success());
        assert!(matches!(
            heartbeat(&state, &modules, None).unwrap(),
            Answer::Refused(_)
        ));
    }

    #[test]
    fn a_single_node_cluster_comes_as_kube_settings() {
        let answer = json!({"kube": {"enabled": true, "no_traefik": true, "api_from": []}});
        let kube = kube_of(&answer).unwrap();
        assert!(kube.enabled && kube.no_traefik && !kube.agent && !kube.hardened);
        assert!(!kube.cluster_init && kube.server.is_empty());
        assert_eq!(kube.api_from, Some(vec![]));
        assert_eq!(kube_of(&json!({})), None);
        assert_eq!(kube_of(&json!({"kube": null})), None);
        // Settings that don't hold together are not taken.
        assert_eq!(
            kube_of(&json!({"kube": {"agent": true, "enabled": true}})),
            None
        );
        assert_eq!(kube_of(&json!({"kube": "single"})), None);
    }

    /// A key without `hosts.enroll` is told so by name.
    #[test]
    fn a_403_names_the_missing_permission() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let _ = conn.read(&mut request).unwrap();
            let body =
                r#"{"detail":"This needs the permission hosts.enroll.","missing":"hosts.enroll"}"#;
            write!(
                conn,
                "HTTP/1.1 403 Forbidden\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        let err = enroll(&endpoint, "key").unwrap_err().to_string();
        server.join().unwrap();
        assert!(
            err.contains("hasn't got the permission hosts.enroll"),
            "{err}"
        );
    }

    #[test]
    fn a_missing_file_is_nothing_to_do() {
        assert_eq!(Settings::load("/nonexistent/callhome.toml").unwrap(), None);
        assert_eq!(State::load("/nonexistent/callhome.toml").unwrap(), None);
    }
}
