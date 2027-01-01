// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Shells into workspaces, relayed: the browser can't reach a cluster, but
//! the uzcode daemon on its controller can reach us.
//!
//! The daemon keeps one WebSocket open to an API instance
//! (`GET /hosts/connect`, with the host's secret) and every shell into a
//! workspace of that cluster rides it. On it, the API sends text frames
//!
//! - `{"type": "open", "session": 7, "workspace": "dev", "cols": 120, "rows": 32}`
//! - `{"type": "input", "session": 7, "data": "ls\r"}`
//! - `{"type": "resize", "session": 7, "cols": 100, "rows": 30}`
//! - `{"type": "close", "session": 7}`
//! - `{"type": "workspace", "request": 9, "workspace": "dev", "do": "close"}`:
//!   do something to a workspace (an [`Act`]), as `uz ws` would: `close`,
//!   `purge`, `stop`, `start`, or `make` with a `"user": "ada"`
//! - `{"type": "group", "request": 9, "group": "ci", "node": "ci-x", "do":
//!   "rotate"}`: rotate a node group, or one node of it (no `node` for
//!   all), as `uz kube group rotate` would (#97)
//! - `{"type": "signer", "request": 9, "do": "challenge"}` (or `"sign"`
//!   with an `"assertion"`, `"refresh"` with a `"session"`): ask the
//!   admins' token signer on a controller ([`crate::signer`], #152)
//!
//! and the daemon answers with binary frames, the session's number in four
//! bytes (big endian) and then what the terminal printed, and text frames
//!
//! - `{"type": "closed", "session": 7, "reason": "..."}`: the shell ended;
//! - `{"type": "workspaces", "cluster_id": "...", "workspaces": [...]}`;
//! - `{"type": "groups", "cluster_id": "...", "status": {...}}`: what the
//!   cluster's autoscaler says about its node groups (`null` for none);
//! - `{"type": "done", "request": 9}`, or with `"error": "..."`: how an
//!   [`Act`] went; the signer's answer is in its `"result"`.
//!
//! The browser's side is restty's own PTY protocol, as `uz agent serve`
//! speaks it: output in binary frames, keys and sizes as JSON text.
//!
//! On a bastion, the daemon's socket carries admin shells: a login on the
//! host itself, which the daemon records in the bastion's session logs.
//! Their `open` has `"host": true` and `"who"`, the account it is for (its
//! email, else its username), in place of a workspace, and
//! `"kube_token"`, an ID token for the account that kubectl there logs in
//! to the cluster with (#140), which the cluster's controllers signed for
//! the admin's passkey touch ([`crate::signer`], #152). A fresh one
//! follows before it runs out: `{"type": "token", "session": 7,
//! "kube_token": "..."}`.
//!
//! A shell is paid for with a [`Ticket`]: the console asks for one with the
//! session cookie (`POST /workspaces/{host}/{name}/shell`, or
//! `POST /hosts/{host}/shell` for an admin shell) and opens the
//! socket with it. It names the user, the environment, the host and the
//! workspace, is good for a minute and only once, and is signed with the API's secret key, so
//! any instance can check it. The instance the browser lands on hands the
//! socket to the one the host's relay socket is on, if that's another.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::config::Settings;
use crate::environment::EnvironmentId;

/// How long a ticket is good for.
pub const TICKET_SECONDS: i64 = 60;

/// The most shells one host carries at once.
pub const MAX_SESSIONS: usize = 16;

/// How long a host has to do an [`Act`] and say so.
pub const ACT_SECONDS: u64 = 50;

/// What the console may have a host do to one of its workspaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// Remove it and keep its home, as `uz ws down` does.
    Close,
    /// Remove it with its home, as `uz ws down --purge` does.
    Purge,
    /// Stop it and keep its home, as `uz ws stop` does.
    Stop,
    /// Start it again, as `uz ws start` does.
    Start,
    /// Make it with `user` in it, as `uz ws up` does.
    Make { user: String },
    /// Not a workspace: rotate the node group the ticket names, or only
    /// its `node`, as `uz kube group rotate` does (#97).
    Rotate { node: String },
}

impl Act {
    /// Its name on the relay socket and in the internal address.
    pub fn name(&self) -> &'static str {
        match self {
            Act::Close => "close",
            Act::Purge => "purge",
            Act::Stop => "stop",
            Act::Start => "start",
            Act::Make { .. } => "make",
            Act::Rotate { .. } => "rotate",
        }
    }

    /// The user it makes the workspace for, if it makes one; the node it
    /// rotates, if it rotates one.
    pub fn user(&self) -> &str {
        match self {
            Act::Make { user } => user,
            Act::Rotate { node } => node,
            _ => "",
        }
    }

    /// What a ticket for it is signed for: its name, and the user it makes
    /// the workspace for, so a ticket is good for that and nothing else.
    pub fn purpose(&self) -> String {
        match self {
            Act::Make { user } => format!("make {user}"),
            Act::Rotate { node } => format!("rotate {node}"),
            act => act.name().to_string(),
        }
    }

    /// The act named `name`; `user` is the one a made workspace is for.
    pub fn parse(name: &str, user: &str) -> Option<Act> {
        match name {
            "close" => Some(Act::Close),
            "purge" => Some(Act::Purge),
            "stop" => Some(Act::Stop),
            "start" => Some(Act::Start),
            "rotate" => Some(Act::Rotate {
                node: user.to_string(),
            }),
            "make" => Some(Act::Make {
                user: user.to_string(),
            }),
            _ => None,
        }
    }
}

/// How a host did an [`Act`]: why it didn't, if it didn't.
/// How a host answered: what it said (`result`, `null` for an [`Act`]), or
/// why it couldn't.
pub type Done = Result<serde_json::Value, String>;

/// What a shell's browser side is told by its host.
pub enum Down {
    /// What the terminal printed.
    Output(Bytes),
    /// The shell exited, with its exit status.
    Exited(i32),
    /// The shell ended for another reason: why.
    Closed(String),
}

/// One host's relay socket, as this instance holds it.
pub struct HostLink {
    /// Which socket this is, so a newer one isn't torn down by an old one.
    pub generation: u64,
    pub environment: EnvironmentId,
    /// Text frames for the daemon.
    pub tx: mpsc::UnboundedSender<String>,
    /// The shells riding it, by session number.
    pub sessions: Mutex<HashMap<u32, mpsc::Sender<Down>>>,
    /// The [`Act`]s the host was asked to do and hasn't answered, by
    /// request number.
    pub asks: Mutex<HashMap<u32, oneshot::Sender<Done>>>,
}

impl HostLink {
    /// Tell the daemon `message`; false when the socket is gone.
    pub fn send(&self, message: serde_json::Value) -> bool {
        self.tx.send(message.to_string()).is_ok()
    }

    /// Take shell `session` on, unless the host carries [`MAX_SESSIONS`].
    pub fn add_session(&self, session: u32, tx: mpsc::Sender<Down>) -> bool {
        let mut sessions = lock(&self.sessions);
        if sessions.len() >= MAX_SESSIONS {
            return false;
        }
        sessions.insert(session, tx);
        true
    }

    /// Where shell `session`'s output goes, while it is open.
    pub fn session(&self, session: u32) -> Option<mpsc::Sender<Down>> {
        lock(&self.sessions).get(&session).cloned()
    }

    /// Let go of shell `session`; where its output went, if it was open.
    pub fn end_session(&self, session: u32) -> Option<mpsc::Sender<Down>> {
        lock(&self.sessions).remove(&session)
    }

    /// Ask the host to do `act` to `workspace`, as request `request`; how
    /// it went comes on the receiver, which errs when the socket goes first.
    pub fn ask(&self, request: u32, act: &Act, workspace: &str) -> oneshot::Receiver<Done> {
        let (tx, rx) = oneshot::channel();
        lock(&self.asks).insert(request, tx);
        let mut message = serde_json::json!({
            "type": "workspace", "request": request, "workspace": workspace, "do": act.name(),
        });
        match act {
            Act::Make { user } => message["user"] = serde_json::json!(user),
            Act::Rotate { node } => {
                message = serde_json::json!({
                    "type": "group", "request": request, "group": workspace, "do": act.name(),
                });
                if !node.is_empty() {
                    message["node"] = serde_json::json!(node);
                }
            }
            _ => {}
        }
        if !self.send(message) {
            lock(&self.asks).remove(&request);
        }
        rx
    }

    /// Ask the admins' token signer on this controller (#152; see
    /// [`crate::signer`]) for `message` (its `"do"` and what that takes),
    /// as request `request`; its answer comes on the receiver.
    pub fn ask_signer(
        &self,
        request: u32,
        mut message: serde_json::Value,
    ) -> oneshot::Receiver<Done> {
        let (tx, rx) = oneshot::channel();
        lock(&self.asks).insert(request, tx);
        message["type"] = serde_json::json!("signer");
        message["request"] = serde_json::json!(request);
        if !self.send(message) {
            lock(&self.asks).remove(&request);
        }
        rx
    }

    /// The host's answer to request `request`.
    pub fn answer(&self, request: u32, done: Done) {
        if let Some(tx) = lock(&self.asks).remove(&request) {
            let _ = tx.send(done);
        }
    }

    /// Forget request `request`, unanswered.
    pub fn forget(&self, request: u32) {
        lock(&self.asks).remove(&request);
    }
}

/// The relay sockets and shells on this instance.
pub struct Hub {
    /// Where the other instances reach this one.
    pub internal_url: String,
    hosts: Mutex<HashMap<Uuid, Arc<HostLink>>>,
    /// The tickets used, with when they run out, so each is good once.
    used: Mutex<HashMap<String, i64>>,
    generation: AtomicU64,
    session: AtomicU32,
}

impl Hub {
    pub fn new(internal_url: String) -> Hub {
        Hub {
            internal_url,
            hosts: Mutex::default(),
            used: Mutex::default(),
            generation: AtomicU64::new(1),
            session: AtomicU32::new(1),
        }
    }

    /// Take a new relay socket for `host_id`, in place of any older one.
    pub fn attach(
        &self,
        host_id: Uuid,
        environment: EnvironmentId,
        tx: mpsc::UnboundedSender<String>,
    ) -> Arc<HostLink> {
        let link = Arc::new(HostLink {
            generation: self.generation.fetch_add(1, Ordering::Relaxed),
            environment,
            tx,
            sessions: Mutex::default(),
            asks: Mutex::default(),
        });
        let old = lock(&self.hosts).insert(host_id, link.clone());
        if let Some(old) = old {
            close_all(&old, "The host connected again; open the shell again.");
        }
        link
    }

    /// Let go of `link`, and end its shells; whether it was the host's
    /// current socket here.
    pub fn detach(&self, host_id: &Uuid, link: &HostLink) -> bool {
        let mut hosts = lock(&self.hosts);
        let current = hosts
            .get(host_id)
            .is_some_and(|l| l.generation == link.generation);
        if current {
            hosts.remove(host_id);
        }
        drop(hosts);
        close_all(link, "The host went away.");
        current
    }

    pub fn link(&self, host_id: &Uuid) -> Option<Arc<HostLink>> {
        lock(&self.hosts).get(host_id).cloned()
    }

    pub fn next_session(&self) -> u32 {
        self.session.fetch_add(1, Ordering::Relaxed)
    }

    /// Use `ticket` up; false when it was used before.
    pub fn use_ticket(&self, ticket: &Ticket) -> bool {
        let now = Utc::now().timestamp();
        let mut used = lock(&self.used);
        used.retain(|_, expires| *expires > now);
        used.insert(ticket.nonce.clone(), ticket.expires_at)
            .is_none()
    }
}

fn close_all(link: &HostLink, why: &str) {
    for (_, tx) in lock(&link.sessions).drain() {
        let _ = tx.try_send(Down::Closed(why.into()));
    }
    // Unanswered, they err on their receivers.
    lock(&link.asks).clear();
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a ticket for an admin shell is signed for.
pub const ADMIN_SHELL: &str = "admin shell";

/// What a ticket is good for.
#[derive(Debug, Clone, PartialEq)]
pub struct Ticket {
    pub user_id: Uuid,
    /// The environment its host has to be in: the one the call that made it
    /// was about (ADR-0008).
    pub environment: EnvironmentId,
    pub host_id: Uuid,
    pub workspace: String,
    pub expires_at: i64,
    pub nonce: String,
}

/// A ticket is signed for what it is good for: "shell", or an [`Act`]'s
/// name, so one for a shell can't close a workspace.
fn mac(purpose: &str, secret_key: &str) -> Hmac<Sha256> {
    Hmac::<Sha256>::new_from_slice(format!("uzcode {purpose} ticket:{secret_key}").as_bytes())
        .expect("HMAC takes a key of any size")
}

impl Ticket {
    pub fn new(
        user_id: Uuid,
        environment: EnvironmentId,
        host_id: Uuid,
        workspace: &str,
    ) -> Ticket {
        let mut nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut nonce);
        Ticket {
            user_id,
            environment,
            host_id,
            workspace: workspace.to_string(),
            expires_at: Utc::now().timestamp() + TICKET_SECONDS,
            nonce: URL_SAFE_NO_PAD.encode(nonce),
        }
    }

    /// One for an admin shell on `host_id`, for `who`, which the host's
    /// session log names: it goes where a workspace's name does, base64url
    /// so it has no dot. Encode it for [`ADMIN_SHELL`].
    pub fn admin(user_id: Uuid, environment: EnvironmentId, host_id: Uuid, who: &str) -> Ticket {
        Ticket::new(user_id, environment, host_id, &URL_SAFE_NO_PAD.encode(who))
    }

    /// Who an admin shell's ticket is for.
    pub fn who(&self) -> String {
        URL_SAFE_NO_PAD
            .decode(&self.workspace)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default()
    }

    /// `user.environment.host.workspace.expires.nonce.signature`: no field
    /// has a dot in it (a workspace name is lowercase letters, digits and dashes).
    pub fn encode(&self, secret_key: &str) -> String {
        self.encode_for("shell", secret_key)
    }

    /// The ticket, good for `purpose` only.
    pub fn encode_for(&self, purpose: &str, secret_key: &str) -> String {
        let body = format!(
            "{}.{}.{}.{}.{}.{}",
            self.user_id,
            self.environment,
            self.host_id,
            self.workspace,
            self.expires_at,
            self.nonce
        );
        let mut mac = mac(purpose, secret_key);
        mac.update(body.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{body}.{sig}")
    }

    /// The ticket `raw` is, if it is signed with `secret_key` and still good.
    pub fn decode(raw: &str, secret_key: &str) -> Option<Ticket> {
        Ticket::decode_for(raw, "shell", secret_key)
    }

    /// The ticket `raw` is, if it is signed for `purpose` with `secret_key`
    /// and still good.
    pub fn decode_for(raw: &str, purpose: &str, secret_key: &str) -> Option<Ticket> {
        let (body, sig) = raw.rsplit_once('.')?;
        let sig = URL_SAFE_NO_PAD.decode(sig).ok()?;
        let mut mac = mac(purpose, secret_key);
        mac.update(body.as_bytes());
        let want = mac.finalize().into_bytes();
        if !bool::from(want.as_slice().ct_eq(&sig)) {
            return None;
        }
        let parts: Vec<&str> = body.split('.').collect();
        let [user, environment, host, workspace, expires, nonce] = parts.as_slice() else {
            return None;
        };
        let ticket = Ticket {
            user_id: Uuid::parse_str(user).ok()?,
            environment: environment.parse().ok()?,
            host_id: Uuid::parse_str(host).ok()?,
            workspace: workspace.to_string(),
            expires_at: expires.parse().ok()?,
            nonce: nonce.to_string(),
        };
        (ticket.expires_at > Utc::now().timestamp()).then_some(ticket)
    }
}

/// Where the other instances reach this one: `UZCODE_AGENT_INTERNAL_URL`,
/// else this pod's address (what its own hostname resolves to, as
/// Kubernetes writes it in /etc/hosts) with `bind`'s port.
pub async fn internal_url(settings: &Settings) -> String {
    if let Some(url) = &settings.internal_url {
        return url.clone();
    }
    let port = settings
        .bind
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(8000);
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty());
    if let Some(hostname) = hostname
        && let Ok(addrs) = tokio::net::lookup_host((hostname.as_str(), port)).await
    {
        let addrs: Vec<_> = addrs.collect();
        let pick = addrs
            .iter()
            .find(|a| a.is_ipv4() && !a.ip().is_loopback())
            .or_else(|| addrs.iter().find(|a| !a.ip().is_loopback()));
        if let Some(addr) = pick {
            return format!("http://{addr}");
        }
    }
    format!("http://127.0.0.1:{port}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket() -> Ticket {
        let environment = EnvironmentId::first_of(&Uuid::new_v4());
        Ticket::new(Uuid::new_v4(), environment, Uuid::new_v4(), "dev")
    }

    #[test]
    fn a_ticket_is_good_with_its_signature_only() {
        let t = ticket();
        let raw = t.encode("key");
        assert_eq!(Ticket::decode(&raw, "key"), Some(t.clone()));
        assert_eq!(Ticket::decode(&raw, "other key"), None);
        let forged = raw.replacen(".dev.", ".prod.", 1);
        assert_eq!(Ticket::decode(&forged, "key"), None);
        let elsewhere = t.user_id.to_string();
        let forged = raw.replacen(&t.environment.to_string(), &elsewhere, 1);
        assert_ne!(forged, raw);
        assert_eq!(Ticket::decode(&forged, "key"), None);
        assert_eq!(Ticket::decode("nonsense", "key"), None);
        // Good for a shell only.
        assert_eq!(Ticket::decode_for(&raw, "close", "key"), None);
        let close = t.encode_for("close", "key");
        assert_eq!(Ticket::decode(&close, "key"), None);
        assert_eq!(Ticket::decode_for(&close, "close", "key"), Some(t.clone()));
        // One to make a workspace is good for that user only.
        let ada = Act::parse("make", "ada").unwrap();
        let make = t.encode_for(&ada.purpose(), "key");
        let bob = Act::parse("make", "bob").unwrap().purpose();
        assert_eq!(Ticket::decode_for(&make, &bob, "key"), None);
        assert_eq!(Ticket::decode_for(&make, &ada.purpose(), "key"), Some(t));
        assert_eq!(Act::parse("start", "ada"), Some(Act::Start));
        assert_eq!(Act::parse("explode", ""), None);
    }

    #[test]
    fn an_admin_shell_ticket_names_who_and_is_good_for_that_only() {
        let environment = EnvironmentId::first_of(&Uuid::new_v4());
        let (ada, bastion) = (Uuid::new_v4(), Uuid::new_v4());
        let t = Ticket::admin(ada, environment, bastion, "ada.l@example.com");
        assert_eq!(t.who(), "ada.l@example.com");
        let raw = t.encode_for(ADMIN_SHELL, "key");
        assert_eq!(raw.split('.').count(), 7, "no dot of its own");
        assert_eq!(
            Ticket::decode_for(&raw, ADMIN_SHELL, "key"),
            Some(t.clone())
        );
        // Not a workspace's shell, nor the other way round.
        assert_eq!(Ticket::decode(&raw, "key"), None);
        let shell = t.encode("key");
        assert_eq!(Ticket::decode_for(&shell, ADMIN_SHELL, "key"), None);
    }

    #[test]
    fn a_ticket_runs_out_and_is_good_once() {
        let mut t = ticket();
        t.expires_at = Utc::now().timestamp() - 1;
        assert_eq!(Ticket::decode(&t.encode("key"), "key"), None);

        let hub = Hub::new("http://127.0.0.1:8000".into());
        let t = ticket();
        assert!(hub.use_ticket(&t));
        assert!(!hub.use_ticket(&t));
    }

    #[test]
    fn a_new_socket_takes_over_and_the_old_one_lets_go_quietly() {
        let hub = Hub::new("http://127.0.0.1:8000".into());
        let host = Uuid::new_v4();
        let environment = EnvironmentId::first_of(&Uuid::new_v4());
        let (tx, _rx) = mpsc::unbounded_channel();
        let old = hub.attach(host, environment, tx.clone());
        let new = hub.attach(host, environment, tx);
        assert!(!hub.detach(&host, &old));
        assert_eq!(hub.link(&host).unwrap().generation, new.generation);
        assert!(hub.detach(&host, &new));
        assert!(hub.link(&host).is_none());
    }
}
