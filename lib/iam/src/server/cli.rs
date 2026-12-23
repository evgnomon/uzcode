// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz iam ...` on staff's own machine (#186): IAM's management API, which
//! the edge serves only to the mesh, on port 8443 of IAM's name through the
//! bastion (ADR-0001's `staff` zone, #185), with a token made after a
//! passkey touch. Everyday grants need neither `curl` nor the break-glass
//! `uz-iam iam` through `kubectl exec`.
//!
//! The token comes from IAM's OpenID Connect issuer as the public client
//! `uz` (no secret, PKCE, RFC 8252): the browser opens IAM's login asking
//! for a touch (`acr_values=phr`), and comes back to a one-off listener on
//! the loopback address. The tokens are kept in
//! `~/.cache/uzcode/iam/<host>.json`, and refreshed without a new touch
//! for as long as it holds ([`iam::TOUCH_HOURS`]); after that, the next
//! command opens the browser again.
//!
//! IAM's name: `--host` (or `UZ_IAM_HOST`, or `iam_host:` under `uz:` in
//! config.yaml), else the cluster's `iam_host` in the user config (under
//! `kube: <context>:`, kubectl's context or `--context`).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use rand::RngCore;
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::command::{self, Command};

/// IAM's client for `uz iam`: an OIDC client with no secret, which may
/// send a login back to the loopback address on any port.
pub const CLIENT_ID: &str = "uz";

/// The port of IAM's name that serves the management API, to the mesh.
pub const STAFF_PORT: u16 = 8443;

/// How long the browser has to come back.
const LOGIN_WAIT: Duration = Duration::from_secs(300);

pub const USAGE: &str = "       uz iam login | logout
       uz iam roles [NAME] | groups [NAME]
       uz iam show EMAIL
       uz iam grant EMAIL role NAME [--until DATE]
       uz iam grant EMAIL group NAME
       uz iam revoke EMAIL role|group NAME
           [--host IAM_HOST] [--context CONTEXT]";

pub const HELP: &str = "  login             touch your passkey at IAM in the browser, for a token
                    that manages for the next hours (the other commands
                    do it too when they need one)
  logout            forget the token
  roles, groups,    as uz-iam iam's, through IAM's management API on
  show, grant,      https://IAM_HOST:8443, which answers only to the mesh;
  revoke            only an owner gives or takes away roles staff and
                    owner or group staff, and nobody gives or takes away a
                    role carrying a permission they haven't got";

/// Whether `args` is a command of `uz iam` on staff's machine.
pub fn wants(args: &[&str]) -> bool {
    matches!(
        args.first(),
        Some(
            &("login"
                | "logout"
                | "roles"
                | "role"
                | "groups"
                | "group"
                | "show"
                | "grant"
                | "revoke")
        )
    )
}

/// `args` without `--host` and `--context` and their values, and those.
fn options(args: &[&str]) -> Result<(Vec<String>, Option<String>, Option<String>)> {
    let mut rest = Vec::new();
    let (mut host, mut context) = (None, None);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut take = |name: &str, slot: &mut Option<String>| -> Result<bool> {
            if *arg == name {
                let value = it.next().with_context(|| format!("{name} takes a value"))?;
                *slot = Some(value.to_string());
                return Ok(true);
            }
            if let Some(value) = arg.strip_prefix(&format!("{name}=")) {
                *slot = Some(value.to_string());
                return Ok(true);
            }
            Ok(false)
        };
        if take("--host", &mut host)? || take("--context", &mut context)? {
            continue;
        }
        rest.push(arg.to_string());
    }
    Ok((rest, host, context))
}

/// Where IAM is: its public address (for the login) and the staff one
/// (for the management API). A name is `https://NAME` and
/// `https://NAME:8443`; an address with a port or plain HTTP (IAM run
/// locally) serves both itself.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Iam {
    public: String,
    staff: String,
    /// What the tokens are kept under.
    name: String,
}

impl Iam {
    fn of(given: &str) -> Result<Iam> {
        let given = given.trim().trim_end_matches('/');
        let address = if given.contains("://") {
            given.to_string()
        } else {
            format!("https://{}", given.trim_end_matches('.').to_lowercase())
        };
        let url = url::Url::parse(&address).with_context(|| format!("{given:?} isn't a name"))?;
        let host = url.host_str().context("IAM's address names no host")?;
        let public = url.origin().ascii_serialization();
        let staff = if url.scheme() == "https" && url.port().is_none() {
            format!("https://{host}:{STAFF_PORT}")
        } else {
            public.clone()
        };
        let name = match url.port() {
            Some(port) => format!("{host}_{port}"),
            None => host.to_string(),
        };
        Ok(Iam {
            public,
            staff,
            name,
        })
    }
}

/// IAM's name, as `--host`, the environment or the user config give it.
fn find_iam(host: Option<String>, context: Option<String>) -> Result<Iam> {
    if let Some(host) = uz::flag::value(host, "--iam-host") {
        return Iam::of(&host);
    }
    let context = match context {
        Some(context) => context,
        None => uz::kube::cluster::current_context()?,
    };
    let vars = uz::configure::vars::Vars::load(uz::configure::vars::LoadOptions {
        profile: None,
        extra: Vec::new(),
        roles_dir: None,
        config_file: None,
        overlay: vec!["kube".into(), context.clone()],
    })?;
    match uz::kube::var::<String>(&vars, "iam_host")? {
        Some(host) if !host.trim().is_empty() => Iam::of(&host),
        _ => bail!(
            "no iam_host for {context}: set it under kube: {context}: in \
             ~/.config/uzcode/kube.yaml, or pass --host IAM_HOST"
        ),
    }
}

/// The tokens kept for one IAM.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Kept {
    access_token: String,
    /// When the access token runs out.
    expires_at: DateTime<Utc>,
    refresh_token: Option<String>,
}

fn kept_path(iam: &Iam) -> Result<PathBuf> {
    let cache = match std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(std::env::var_os("HOME").context("HOME isn't set")?).join(".cache"),
    };
    Ok(cache.join("uzcode/iam").join(format!("{}.json", iam.name)))
}

fn load(iam: &Iam) -> Option<Kept> {
    let text = std::fs::read_to_string(kept_path(iam).ok()?).ok()?;
    serde_json::from_str(&text).ok()
}

fn keep(iam: &Iam, kept: &Kept) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let path = kept_path(iam)?;
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("making {}", dir.display()))?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("writing {}", path.display()))?;
    file.write_all(serde_json::to_string(kept)?.as_bytes())?;
    Ok(())
}

fn forget(iam: &Iam) -> Result<bool> {
    match std::fs::remove_file(kept_path(iam)?) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// What IAM's token endpoint answered, as kept.
fn kept_of(answer: &Value) -> Result<Kept> {
    let access_token = answer["access_token"]
        .as_str()
        .context("IAM's answer has no access token")?
        .to_string();
    let seconds = answer["expires_in"].as_i64().unwrap_or(600);
    Ok(Kept {
        access_token,
        // A little early, so a token never runs out on the way.
        expires_at: Utc::now() + chrono::Duration::seconds(seconds - 30),
        refresh_token: answer["refresh_token"].as_str().map(str::to_string),
    })
}

/// The one request the browser comes back with: its path and query.
async fn callback(listener: tokio::net::TcpListener) -> Result<url::Url> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        let mut buf = vec![0u8; 8192];
        let mut len = 0;
        while len < buf.len() {
            let n = stream.read(&mut buf[len..]).await?;
            if n == 0 {
                break;
            }
            len += n;
            if buf[..len].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&buf[..len]);
        let target = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or("/");
        let url = url::Url::parse(&format!("http://127.0.0.1{target}"))?;
        if url.path() != "/callback" {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            continue;
        }
        let page = "<!doctype html><meta charset=utf-8><title>uz iam</title>\
                    <p>Back to the terminal: uz iam has what it needs. You may close this tab.</p>";
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{page}",
            page.len()
        );
        let _ = stream.write_all(answer.as_bytes()).await;
        return Ok(url);
    }
}

/// Logs in at IAM in the browser, with a passkey touch, and keeps the
/// tokens.
async fn login(http: &reqwest::Client, iam: &Iam) -> Result<Kept> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("listening on the loopback address for IAM's answer")?;
    let redirect = format!(
        "http://127.0.0.1:{}/callback",
        listener.local_addr()?.port()
    );
    let (state, verifier) = (random_token(), random_token());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", CLIENT_ID)
        .append_pair("redirect_uri", &redirect)
        .append_pair("scope", "openid")
        .append_pair("state", &state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("acr_values", "phr")
        .finish();
    let to = format!("{}/oauth/authorize?{query}", iam.public);
    eprintln!("Touch your passkey at IAM in the browser; if it doesn't open, go to:\n  {to}");
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let _ = std::process::Command::new(opener)
        .arg(&to)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    let back = tokio::time::timeout(LOGIN_WAIT, callback(listener))
        .await
        .context("no answer from the browser in 5 minutes")??;
    let param = |name: &str| {
        back.query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    if param("state").as_deref() != Some(state.as_str()) {
        bail!("that answer is for another login");
    }
    if let Some(error) = param("error") {
        bail!(
            "IAM said no: {}",
            param("error_description").unwrap_or(error)
        );
    }
    let code = param("code").context("IAM's answer has no code")?;
    let answer = http
        .post(format!("{}/oauth/token", iam.public))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &redirect),
            ("client_id", CLIENT_ID),
            ("code_verifier", &verifier),
        ])
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .context("swapping the code at IAM")?;
    let status = answer.status();
    let body: Value = answer.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        bail!("IAM wouldn't swap the code ({status}): {body}");
    }
    let kept = kept_of(&body)?;
    keep(iam, &kept)?;
    Ok(kept)
}

/// New tokens for the kept refresh token; `None` when IAM won't.
async fn refresh(http: &reqwest::Client, iam: &Iam, kept: &Kept) -> Result<Option<Kept>> {
    let Some(token) = &kept.refresh_token else {
        return Ok(None);
    };
    let answer = http
        .post(format!("{}/oauth/token", iam.public))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", token.as_str()),
            ("client_id", CLIENT_ID),
        ])
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .context("refreshing the token at IAM")?;
    if !answer.status().is_success() {
        return Ok(None);
    }
    let kept = kept_of(&answer.json().await?)?;
    keep(iam, &kept)?;
    Ok(Some(kept))
}

/// A live token: the kept one, refreshed, or a new login.
async fn token(http: &reqwest::Client, iam: &Iam) -> Result<Kept> {
    if let Some(kept) = load(iam) {
        if kept.expires_at > Utc::now() {
            return Ok(kept);
        }
        if let Some(kept) = refresh(http, iam, &kept).await? {
            return Ok(kept);
        }
    }
    login(http, iam).await
}

/// One call to the management API with `kept`.
async fn send(
    http: &reqwest::Client,
    iam: &Iam,
    kept: &Kept,
    method: &Method,
    path: &str,
    body: Option<&Value>,
) -> Result<(StatusCode, Value)> {
    let mut request = http
        .request(method.clone(), format!("{}{path}", iam.staff))
        .bearer_auth(&kept.access_token)
        .timeout(Duration::from_secs(30));
    if let Some(body) = body {
        request = request.json(body);
    }
    let answer = request.send().await.with_context(|| {
        format!(
            "calling {}{path}: IAM's management API answers only to the mesh, through the \
             bastion; is this machine on it?",
            iam.staff
        )
    })?;
    let status = answer.status();
    Ok((status, answer.json().await.unwrap_or(Value::Null)))
}

/// Calls the management API, logging in again once when the token won't
/// do: run out, or made without a touch (403 `missing: iam.manage`, with
/// `passkey`).
async fn call(
    http: &reqwest::Client,
    iam: &Iam,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value> {
    let mut kept = token(http, iam).await?;
    let mut fresh = false;
    loop {
        let (status, answer) = send(http, iam, &kept, &method, path, body.as_ref()).await?;
        let stale = status == StatusCode::UNAUTHORIZED
            || (status == StatusCode::FORBIDDEN && answer["passkey"] == true);
        if stale && !fresh {
            kept = login(http, iam).await?;
            fresh = true;
            continue;
        }
        if status.is_success() {
            return Ok(answer);
        }
        if status == StatusCode::NOT_FOUND && answer["detail"].is_null() {
            bail!(
                "{} answered 404: the edge serves IAM's management API only to the mesh, on \
                 port {STAFF_PORT}",
                iam.staff
            );
        }
        match answer["detail"].as_str() {
            Some(detail) => bail!("{detail}"),
            None => bail!("IAM answered {status}: {answer}"),
        }
    }
}

/// An email or a name, as one segment of a path.
fn segment(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

fn day(text: &Value) -> String {
    text.as_str()
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|t| {
            t.with_timezone(&Utc)
                .format("%Y-%m-%d %H:%M UTC")
                .to_string()
        })
        .unwrap_or_else(|| "?".into())
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("?")
}

/// The roles, as `uz-iam iam role` prints them.
fn roles_text(answer: &Value, name: Option<&str>) -> Result<String> {
    let roles: Vec<&Value> = answer["roles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| name.is_none_or(|n| r["name"] == n))
        .collect();
    if let (Some(name), true) = (name, roles.is_empty()) {
        bail!("there is no role {name:?}");
    }
    let mut out = String::new();
    for role in roles {
        out += &format!("{}: {}\n", text(&role["name"]), text(&role["description"]));
        for permission in role["permissions"].as_array().into_iter().flatten() {
            let permission = text(permission);
            let opens = iam::permission(permission).map_or("?", |p| p.opens);
            out += &format!("  {permission:<22} {opens}\n");
        }
    }
    Ok(out)
}

/// The groups, as `uz-iam iam group` prints them.
fn groups_text(answer: &Value, name: Option<&str>) -> Result<String> {
    let groups: Vec<&Value> = answer["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|g| name.is_none_or(|n| g["name"] == n))
        .collect();
    if let (Some(name), true) = (name, groups.is_empty()) {
        bail!("there is no group {name:?}");
    }
    Ok(groups
        .iter()
        .map(|g| {
            let roles: Vec<&str> = g["roles"]
                .as_array()
                .into_iter()
                .flatten()
                .map(text)
                .collect();
            format!(
                "{}: {}\n  roles {}\n",
                text(&g["name"]),
                text(&g["description"]),
                roles.join(", ")
            )
        })
        .collect())
}

/// Why a permission is held, as `iam::Reason` says it.
fn reason_text(reason: &Value) -> String {
    match reason["from"].as_str() {
        Some("role") if reason["until"].is_string() => {
            format!("{} until {}", text(&reason["role"]), day(&reason["until"]))
        }
        Some("role") => text(&reason["role"]).to_string(),
        Some("group") => format!(
            "{} through {}",
            text(&reason["role"]),
            text(&reason["group"])
        ),
        Some("waived") => format!("{} through {}", iam::MEMBER, iam::WAIVED),
        _ => reason.to_string(),
    }
}

/// What an account holds, as `uz-iam iam show` prints it.
fn show_text(answer: &Value) -> String {
    let user = &answer["user"];
    let mut out = format!("{} (user {})\n", text(&user["email"]), text(&user["id"]));
    let groups = answer["groups"].as_array().cloned().unwrap_or_default();
    if groups.is_empty() {
        out += "groups: none\n";
    } else {
        out += "groups:\n";
        for m in &groups {
            out += &format!(
                "  {}, given {} by {}\n",
                text(&m["group_name"]),
                day(&m["granted_at"]),
                text(&m["granted_by"])
            );
        }
    }
    let roles = answer["roles"].as_array().cloned().unwrap_or_default();
    if roles.is_empty() {
        out += "roles held directly: none\n";
    } else {
        out += "roles held directly:\n";
        let now = Utc::now();
        for r in &roles {
            let until = r["until"]
                .as_str()
                .and_then(|t| DateTime::parse_from_rfc3339(t).ok());
            let end = match until {
                None => String::new(),
                Some(t) if t > now => format!(" until {}", day(&r["until"])),
                Some(_) => format!(" (ended {})", day(&r["until"])),
            };
            out += &format!(
                "  {}{end}, given {} by {}\n",
                text(&r["role"]),
                day(&r["granted_at"]),
                text(&r["granted_by"])
            );
        }
    }
    match answer["permissions"].as_object() {
        Some(held) if !held.is_empty() => {
            out += "permissions:\n";
            for (permission, reasons) in held {
                let why: Vec<String> = reasons
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(reason_text)
                    .collect();
                out += &format!("  {permission:<22} {}\n", why.join("; "));
            }
        }
        _ => out += "permissions: none\n",
    }
    let trace = answer["break_glass"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if !trace.is_empty() {
        out += "changed on the database (break-glass):\n";
        for e in &trace {
            out += &format!(
                "  {} {}, by {}: {}\n",
                day(&e["at"]),
                text(&e["what"]),
                text(&e["who"]),
                text(&e["outcome"])
            );
        }
    }
    out
}

/// Runs `uz iam ARGS` on staff's machine.
pub async fn run(args: &[&str]) -> Result<()> {
    let (rest, host, context) = options(args)?;
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    let iam = find_iam(host, context)?;
    let http = reqwest::Client::new();
    let out = match rest.as_slice() {
        ["login"] => {
            login(&http, &iam).await?;
            format!(
                "Logged in at {}: uz iam manages for the next {} hours.\n",
                iam.public,
                iam::TOUCH_HOURS
            )
        }
        ["logout"] => {
            if forget(&iam)? {
                format!("Forgot the token for {}.\n", iam.public)
            } else {
                format!("There was no token for {}.\n", iam.public)
            }
        }
        _ => {
            let mut parsed: Vec<&str> = rest.clone();
            if let Some(first) = parsed.first_mut() {
                *first = match *first {
                    "roles" => "role",
                    "groups" => "group",
                    other => other,
                };
            }
            let command =
                command::parse(&parsed).map_err(|_| anyhow::anyhow!("usage:\n{USAGE}"))?;
            execute(&http, &iam, command).await?
        }
    };
    print!("{out}");
    Ok(())
}

async fn execute(http: &reqwest::Client, iam: &Iam, command: Command) -> Result<String> {
    let user = |email: &str| format!("/iam/users/{}", segment(email));
    Ok(match command {
        Command::Roles(name) => roles_text(
            &call(http, iam, Method::GET, "/iam/roles", None).await?,
            name.as_deref(),
        )?,
        Command::Groups(name) => groups_text(
            &call(http, iam, Method::GET, "/iam/groups", None).await?,
            name.as_deref(),
        )?,
        Command::Show(email) => {
            show_text(&call(http, iam, Method::GET, &user(&email), None).await?)
        }
        Command::GrantRole { email, role, until } => {
            let path = format!("{}/roles/{}", user(&email), segment(&role));
            call(http, iam, Method::PUT, &path, Some(json!({"until": until}))).await?;
            let until = until
                .map(|t| format!(" until {}", t.format("%Y-%m-%d %H:%M UTC")))
                .unwrap_or_default();
            format!("{email} holds role {role}{until}\n")
        }
        Command::JoinGroup { email, group } => {
            let path = format!("{}/groups/{}", user(&email), segment(&group));
            call(http, iam, Method::PUT, &path, None).await?;
            format!("{email} is in group {group}\n")
        }
        Command::RevokeRole { email, role } => {
            let path = format!("{}/roles/{}", user(&email), segment(&role));
            let answer = call(http, iam, Method::DELETE, &path, None).await?;
            if answer["held"] == true {
                format!("{email} no longer holds role {role}\n")
            } else {
                format!("{email} didn't hold role {role} directly\n")
            }
        }
        Command::LeaveGroup { email, group } => {
            let path = format!("{}/groups/{}", user(&email), segment(&group));
            let answer = call(http, iam, Method::DELETE, &path, None).await?;
            if answer["was_in"] == true {
                format!("{email} is no longer in group {group}\n")
            } else {
                format!("{email} wasn't in group {group}\n")
            }
        }
        Command::Passkeys(_) | Command::RemovePasskey { .. } => {
            bail!("passkeys are on your account page at {}", iam.public)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_its_public_and_its_staff_address() {
        assert_eq!(
            Iam::of("IAM.clusterlean.com.").unwrap(),
            Iam {
                public: "https://iam.clusterlean.com".into(),
                staff: "https://iam.clusterlean.com:8443".into(),
                name: "iam.clusterlean.com".into(),
            }
        );
        let local = Iam::of("http://localhost:8100/").unwrap();
        assert_eq!(local.public, "http://localhost:8100");
        assert_eq!(local.staff, "http://localhost:8100");
        assert_eq!(local.name, "localhost_8100");
    }

    #[test]
    fn options_come_out_of_the_command() {
        let (rest, host, context) = options(&[
            "grant",
            "--host",
            "iam.x",
            "a@b.c",
            "role",
            "member",
            "--context=core",
        ])
        .unwrap();
        assert_eq!(rest, ["grant", "a@b.c", "role", "member"]);
        assert_eq!(host.as_deref(), Some("iam.x"));
        assert_eq!(context.as_deref(), Some("core"));
        assert!(wants(&["roles"]) && wants(&["login"]) && !wants(&["iam"]) && !wants(&[]));
    }

    #[test]
    fn show_reads_like_the_break_glass_one() {
        let answer = json!({
            "user": {"id": "u-1", "email": "ada@example.com"},
            "groups": [{"group_name": "staff", "granted_by": "test", "granted_at": "2026-01-02T03:04:05Z"}],
            "roles": [],
            "permissions": {
                "iam.manage": [{"from": "group", "role": "staff", "group": "staff"}],
                "hosts.list": [{"from": "waived"}, {"from": "role", "role": "member", "until": null}],
            },
        });
        let out = show_text(&answer);
        assert!(out.starts_with("ada@example.com (user u-1)\n"), "{out}");
        assert!(
            out.contains("  staff, given 2026-01-02 03:04 UTC by test\n"),
            "{out}"
        );
        assert!(out.contains("roles held directly: none\n"), "{out}");
        assert!(
            out.contains("iam.manage             staff through staff\n"),
            "{out}"
        );
        assert!(
            out.contains("member through membership.waived; member\n"),
            "{out}"
        );
        assert_eq!(segment("a b@c.d"), "a%20b%40c.d");
    }
}
