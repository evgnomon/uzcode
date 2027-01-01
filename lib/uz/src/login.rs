// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Logging in at IAM from someone's own machine, for `uz iam` (#186) and
//! `uz work` (#222): OpenID Connect's code flow as a public client (no
//! secret, PKCE, RFC 8252). The browser opens IAM's login and comes back
//! to a one-off listener on the loopback address; the code is swapped for
//! tokens, kept in `~/.cache/uzcode/iam/<name>.json` (0600) and refreshed
//! from there, so the browser only opens again once IAM won't refresh. A
//! login that's worth more than that, `uz kube login`'s (#153), keeps them
//! in the desktop's keyring instead ([`Login::keyring`]).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::secret::PasswordStore;

/// How long the browser has to come back.
const LOGIN_WAIT: Duration = Duration::from_secs(300);

/// A login at one IAM as one client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    /// IAM's public address, e.g. `https://iam.clusterlean.com`.
    pub issuer: String,
    /// The public client logged in as, e.g. `uz` or `uz-work`.
    pub client_id: String,
    /// What the tokens are kept under in `~/.cache/uzcode/iam/`, without
    /// `.json`.
    pub keep_as: String,
    /// Ask IAM for a passkey touch (`acr_values=phr`).
    pub passkey: bool,
    /// Keep the tokens in the desktop's keyring, never in a file.
    pub keyring: bool,
    /// The command logging in, for the page the browser lands on.
    pub tool: String,
}

/// The tokens kept for a login.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Kept {
    pub access_token: String,
    /// When the access token runs out.
    pub expires_at: DateTime<Utc>,
    pub refresh_token: Option<String>,
}

/// Whether someone sees a browser that opens for a login: they're at this
/// command's terminal. A script, a timer or drive has none.
pub fn someone_here() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal() || std::io::stderr().is_terminal()
}

/// What a name or an address of IAM's is kept under: its host, and its
/// port when it has one (`localhost_8100`).
pub fn keep_name(issuer: &str) -> Result<String> {
    let url = Url::parse(issuer).with_context(|| format!("{issuer:?} isn't an address"))?;
    let host = url.host_str().context("IAM's address names no host")?;
    Ok(match url.port() {
        Some(port) => format!("{host}_{port}"),
        None => host.to_string(),
    })
}

/// `given` as an address: a bare name is `https://NAME`; the origin only.
pub fn address(given: &str) -> Result<String> {
    let given = given.trim().trim_end_matches('/');
    let address = if given.contains("://") {
        given.to_string()
    } else {
        format!("https://{}", given.trim_end_matches('.').to_lowercase())
    };
    let url = Url::parse(&address).with_context(|| format!("{given:?} isn't a name"))?;
    if url.host_str().is_none() {
        bail!("{given:?} names no host");
    }
    Ok(url.origin().ascii_serialization())
}

fn random_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| anyhow::anyhow!("reading random bytes: {err}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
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
async fn callback(listener: tokio::net::TcpListener, tool: &str) -> Result<Url> {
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
        let url = Url::parse(&format!("http://127.0.0.1{target}"))?;
        if url.path() != "/callback" {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            continue;
        }
        let page = format!(
            "<!doctype html><meta charset=utf-8><title>{tool}</title>\
             <p>Back to the terminal: {tool} has what it needs. You may close this tab.</p>"
        );
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{page}",
            page.len()
        );
        let _ = stream.write_all(answer.as_bytes()).await;
        return Ok(url);
    }
}

impl Login {
    fn kept_path(&self) -> Result<PathBuf> {
        let cache = match std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            Some(dir) => PathBuf::from(dir),
            None => {
                PathBuf::from(std::env::var_os("HOME").context("HOME isn't set")?).join(".cache")
            }
        };
        Ok(cache
            .join("uzcode/iam")
            .join(format!("{}.json", self.keep_as)))
    }

    /// The tokens kept, if there are any.
    pub fn load(&self) -> Option<Kept> {
        if self.keyring {
            let kept = PasswordStore::Keyring.get(&self.keep_as).ok()??;
            return serde_json::from_slice(&kept).ok();
        }
        let text = std::fs::read_to_string(self.kept_path().ok()?).ok()?;
        serde_json::from_str(&text).ok()
    }

    pub(crate) fn keep(&self, kept: &Kept) -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        if self.keyring {
            let text = zeroize::Zeroizing::new(serde_json::to_vec(kept)?);
            return PasswordStore::Keyring.put(&self.keep_as, &text);
        }
        let path = self.kept_path()?;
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

    /// Forgets the kept tokens; whether there were any.
    pub fn forget(&self) -> Result<bool> {
        if self.keyring {
            let had = PasswordStore::Keyring.has(&self.keep_as)?;
            PasswordStore::Keyring.delete(&self.keep_as)?;
            return Ok(had);
        }
        match std::fs::remove_file(self.kept_path()?) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    /// Logs in at IAM in the browser and keeps the tokens.
    pub async fn login(&self, http: &reqwest::Client) -> Result<Kept> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .context("listening on the loopback address for IAM's answer")?;
        let redirect = format!(
            "http://127.0.0.1:{}/callback",
            listener.local_addr()?.port()
        );
        let (state, verifier) = (random_token()?, random_token()?);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut to = Url::parse(&format!("{}/oauth/authorize", self.issuer))
            .with_context(|| format!("{:?} isn't IAM's address", self.issuer))?;
        {
            let mut query = to.query_pairs_mut();
            query
                .append_pair("response_type", "code")
                .append_pair("client_id", &self.client_id)
                .append_pair("redirect_uri", &redirect)
                .append_pair("scope", "openid")
                .append_pair("state", &state)
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256");
            if self.passkey {
                query.append_pair("acr_values", "phr");
            }
        }
        let what = if self.passkey {
            "Touch your passkey at IAM"
        } else {
            "Log in at IAM"
        };
        eprintln!("{what} in the browser; if it doesn't open, go to:\n  {to}");
        let opener = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        let _ = std::process::Command::new(opener)
            .arg(to.as_str())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        let back = tokio::time::timeout(LOGIN_WAIT, callback(listener, &self.tool))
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
            .post(format!("{}/oauth/token", self.issuer))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", &redirect),
                ("client_id", &self.client_id),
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
        self.keep(&kept)?;
        Ok(kept)
    }

    /// New tokens for the kept refresh token; `None` when IAM won't.
    pub async fn refresh(&self, http: &reqwest::Client, kept: &Kept) -> Result<Option<Kept>> {
        let Some(token) = &kept.refresh_token else {
            return Ok(None);
        };
        let answer = http
            .post(format!("{}/oauth/token", self.issuer))
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", token.as_str()),
                ("client_id", self.client_id.as_str()),
            ])
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .context("refreshing the token at IAM")?;
        // IAM being down says nothing of the login: try again later.
        if answer.status().is_server_error() {
            bail!("IAM can't refresh the login just now ({})", answer.status());
        }
        if !answer.status().is_success() {
            return Ok(None);
        }
        let kept = kept_of(&answer.json().await?)?;
        self.keep(&kept)?;
        Ok(Some(kept))
    }

    /// A live token: the kept one, refreshed, or a new login.
    pub async fn token(&self, http: &reqwest::Client) -> Result<Kept> {
        match self.kept_token(http).await? {
            Some(kept) => Ok(kept),
            None => self.login(http).await,
        }
    }

    /// The kept token, refreshed when it ran out; `None` when it takes a
    /// login.
    pub async fn kept_token(&self, http: &reqwest::Client) -> Result<Option<Kept>> {
        match self.load() {
            Some(kept) if kept.expires_at > Utc::now() => Ok(Some(kept)),
            Some(kept) => self.refresh(http, &kept).await,
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_addresses() {
        assert_eq!(
            address("IAM.clusterlean.com.").unwrap(),
            "https://iam.clusterlean.com"
        );
        assert_eq!(
            address("http://localhost:8100/").unwrap(),
            "http://localhost:8100"
        );
        assert_eq!(
            keep_name("https://iam.clusterlean.com").unwrap(),
            "iam.clusterlean.com"
        );
        assert_eq!(
            keep_name("http://localhost:8100").unwrap(),
            "localhost_8100"
        );
    }

    #[test]
    fn an_answer_is_kept_a_little_early() {
        let kept = kept_of(&serde_json::json!({
            "access_token": "a", "expires_in": 600, "refresh_token": "r",
        }))
        .unwrap();
        assert_eq!(kept.access_token, "a");
        assert_eq!(kept.refresh_token.as_deref(), Some("r"));
        assert!(kept.expires_at < Utc::now() + chrono::Duration::seconds(600));
        assert!(kept_of(&serde_json::json!({})).is_err());
    }
}
