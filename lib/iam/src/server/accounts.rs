// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Email accounts: the password, the code mailed to finish a sign up, a
//! log in or a reset, and the storage behind them.
//!
//! A sign up takes the email and password first, then a six digit code
//! mailed to the address, good for [`CODE_MINUTES`] and [`MAX_TRIES`]
//! guesses. The account is only made once the code is right. A log in takes
//! the email and password, then the code of the authenticator app; the
//! mailed one only when the account turned it on, or has no app yet. A
//! reset takes the address and a new password, then the mailed code and the
//! app's; an address without an account gets the same answers, no mail and
//! no row ([`decoy_token`]). What comes after what is `authenticator.rs`'s.
//!
//! Passwords are scrypt hashes in the `scrypt$N$r$p$salt$hash` form the
//! console and uz-agent-api use, so their accounts carry over as they are.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use rand::{Rng, RngCore};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

use super::store::{Store, hash, token_urlsafe};

/// How long a mailed code works.
pub const CODE_MINUTES: i64 = 10;
/// Wrong codes a challenge takes before it's gone.
pub const MAX_TRIES: i32 = 5;

// scrypt's cost: N = 2^15, r = 8, p = 1, as the console had it.
const SCRYPT_LOG_N: u8 = 15;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;
const KEY_LEN: usize = 32;

pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// Why `email` and `password` can't make an account (or be its new
/// password), or `None` when they can.
pub fn signup_problem(email: &str, password: &str) -> Option<&'static str> {
    let looks_right = || {
        if email.len() > 254 || email.chars().any(char::is_whitespace) {
            return false;
        }
        let Some((local, domain)) = email.split_once('@') else {
            return false;
        };
        !local.is_empty()
            && !domain.contains('@')
            && domain
                .char_indices()
                .any(|(i, c)| c == '.' && i > 0 && i + 1 < domain.len())
    };
    if !looks_right() {
        return Some("That doesn't look like an email address.");
    }
    let length = password.chars().count();
    if length < 10 {
        return Some("Pick a password of at least 10 characters.");
    }
    if length > 1024 {
        return Some("That password is a bit too long.");
    }
    None
}

pub fn normalize_username(username: &str) -> String {
    username.trim().to_lowercase()
}

/// The longest a username may be, as on GitHub.
pub const USERNAME_MAX: usize = 39;

/// Names a username can't be: they'd clash with the paths of the console or
/// of what logs in with IAM (Forgejo keeps these for itself), or
/// pass for us.
const RESERVED: &[&str] = &[
    "about",
    "account",
    "admin",
    "administrator",
    "api",
    "app",
    "assets",
    "attachments",
    "auth",
    "avatar",
    "avatars",
    "billing",
    "captcha",
    "commits",
    "console",
    "debug",
    "docs",
    "error",
    "explore",
    "forgejo",
    "forgejo-actions",
    "ghost",
    "git",
    "gitea",
    "gitea-actions",
    "help",
    "hosts",
    "info",
    "issues",
    "login",
    "logout",
    "mail",
    "metrics",
    "milestones",
    "new",
    "news",
    "notifications",
    "oauth",
    "openid",
    "org",
    "postmaster",
    "pricing",
    "pulls",
    "raw",
    "repo",
    "repo-avatars",
    "root",
    "search",
    "security",
    "settings",
    "signup",
    "ssh",
    "staff",
    "support",
    "system",
    "uz",
    "uzcode",
    "user",
    "users",
    "v1",
    "v2",
    "webmaster",
    "www",
];

/// Why `username` (already normalized) can't be one, or `None` when it can:
/// 2 to 39 lowercase letters, digits and dashes, a letter or digit at each
/// end and no two dashes in a row, so it is a name everywhere it goes.
pub fn username_problem(username: &str) -> Option<&'static str> {
    if username.is_empty() {
        return Some("Pick a username.");
    }
    if username.len() < 2 {
        return Some("Pick a username of at least 2 characters.");
    }
    if username.len() > USERNAME_MAX {
        return Some("Pick a username of at most 39 characters.");
    }
    if !username
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Some("A username can have letters, digits and dashes, nothing else.");
    }
    if username.starts_with('-') || username.ends_with('-') || username.contains("--") {
        return Some("A username can't start or end with a dash, or have two in a row.");
    }
    if RESERVED.contains(&username) {
        return Some("That username is kept for the site. Try another.");
    }
    None
}

fn derive(password: &str, salt: &[u8], log_n: u8, r: u32, p: u32) -> Result<Vec<u8>> {
    let params = scrypt::Params::new(log_n, r, p, KEY_LEN)
        .map_err(|err| anyhow::anyhow!("scrypt parameters: {err}"))?;
    let password: String = password.nfkc().collect();
    let mut key = vec![0u8; KEY_LEN];
    scrypt::scrypt(password.as_bytes(), salt, &params, &mut key)
        .map_err(|err| anyhow::anyhow!("scrypt: {err}"))?;
    Ok(key)
}

/// `scrypt$N$r$p$salt$hash`, base64url, so the cost can rise later and
/// old hashes still check. Slow on purpose: call it off the async threads.
pub fn hash_password(password: &str) -> Result<String> {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let key = derive(password, &salt, SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P)?;
    Ok(format!(
        "scrypt${}${SCRYPT_R}${SCRYPT_P}${}${}",
        1u64 << SCRYPT_LOG_N,
        URL_SAFE_NO_PAD.encode(salt),
        URL_SAFE_NO_PAD.encode(key)
    ))
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    let ["scrypt", n, r, p, salt, want] = parts.as_slice() else {
        return false;
    };
    let (Ok(n), Ok(r), Ok(p)) = (n.parse::<u64>(), r.parse::<u32>(), p.parse::<u32>()) else {
        return false;
    };
    if !n.is_power_of_two() || n < 2 {
        return false;
    }
    let (Ok(salt), Ok(want)) = (URL_SAFE_NO_PAD.decode(salt), URL_SAFE_NO_PAD.decode(want)) else {
        return false;
    };
    match derive(password, &salt, n.trailing_zeros() as u8, r, p) {
        Ok(got) => got.len() == want.len() && bool::from(got.ct_eq(&want)),
        Err(_) => false,
    }
}

/// [`hash_password`] on a blocking thread.
pub async fn hash_password_async(password: String) -> Result<String> {
    tokio::task::spawn_blocking(move || hash_password(&password)).await?
}

/// [`verify_password`] on a blocking thread. Without a stored hash it
/// checks against a made-up one, so a login takes as long either way.
pub async fn verify_password_async(password: String, stored: Option<String>) -> Result<bool> {
    tokio::task::spawn_blocking(move || match stored {
        Some(stored) => verify_password(&password, &stored),
        None => {
            static DUMMY: OnceLock<String> = OnceLock::new();
            let dummy = DUMMY.get_or_init(|| hash_password(&token_urlsafe()).unwrap_or_default());
            verify_password(&password, dummy);
            false
        }
    })
    .await
    .map_err(Into::into)
}

/// Six digits from the OS random source, leading zeros kept.
pub fn new_code() -> String {
    format!("{:06}", rand::rng().random_range(0..1_000_000))
}

/// Strips the spaces and dashes people type or paste a code with.
pub fn clean_code(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect()
}

fn code_hash(token: &str, code: &str) -> String {
    hash(&format!("{token}\0{code}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Signup,
    Login,
    Reset,
}

impl Purpose {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Purpose::Signup => "signup",
            Purpose::Login => "login",
            Purpose::Reset => "reset",
        }
    }

    pub(super) fn parse(s: &str) -> Option<Self> {
        match s {
            "signup" => Some(Purpose::Signup),
            "login" => Some(Purpose::Login),
            "reset" => Some(Purpose::Reset),
            _ => None,
        }
    }
}

/// What a code finishes once it is right.
#[derive(Debug, Clone)]
pub struct Pending {
    pub purpose: Purpose,
    pub email: String,
    /// Who logs in or resets; a sign up has no user yet, nor a reset for an
    /// address without an account.
    pub user_id: Option<Uuid>,
    /// The new password's hash, for a sign up or a reset.
    pub password_hash: Option<String>,
    /// The username a sign up picked.
    pub username: Option<String>,
    /// The authenticator app's code was right before this one was mailed.
    pub app: bool,
}

#[derive(Debug)]
pub enum Checked {
    Ok(Pending),
    /// Run out, used up, or never there.
    Gone,
    Wrong,
}

/// The mail a code goes out in: `(subject, text)`.
pub fn message(purpose: Purpose, code: &str, brand: &str) -> (String, String) {
    let (what, ignore) = match purpose {
        Purpose::Signup => (
            "finish signing up to",
            "If you didn't sign up, someone typed your address by mistake. Ignore this mail and no account is made.",
        ),
        Purpose::Login => (
            "log in to",
            "If this wasn't you, someone knows your password. Don't share this code with anyone.",
        ),
        Purpose::Reset => (
            "set a new password on",
            "If you didn't ask for this, ignore this mail: your password stays as it is. Don't share this code with anyone.",
        ),
    };
    (
        format!("{code} is your {brand} code"),
        format!(
            "Hi,\n\nYour code to {what} {brand} is:\n\n    {code}\n\nIt works for {CODE_MINUTES} minutes.\n\n{ignore}\n\n{brand}\n"
        ),
    )
}

/// Counts per key in a sliding window, so a password can't be guessed at
/// speed, nor an inbox flooded with codes. Per instance. Keys whose hits
/// have all run out are dropped once a window, so a script with random
/// emails can't grow it for good.
pub struct Limiter {
    max: usize,
    window: Duration,
    hits: Mutex<HashMap<String, Vec<Instant>>>,
    swept: Mutex<Instant>,
}

impl Limiter {
    pub fn new(max: usize, window: Duration) -> Self {
        Self {
            max,
            window,
            hits: Mutex::new(HashMap::new()),
            swept: Mutex::new(Instant::now()),
        }
    }

    pub fn blocked(&self, key: &str) -> bool {
        let mut hits = self.hits.lock().unwrap();
        let now = Instant::now();
        let recent: Vec<Instant> = hits
            .get(key)
            .map(|times| {
                times
                    .iter()
                    .copied()
                    .filter(|t| now.duration_since(*t) < self.window)
                    .collect()
            })
            .unwrap_or_default();
        let blocked = recent.len() >= self.max;
        if recent.is_empty() {
            hits.remove(key);
        } else {
            hits.insert(key.to_string(), recent);
        }
        blocked
    }

    pub fn fail(&self, key: &str) {
        let now = Instant::now();
        let mut hits = self.hits.lock().unwrap();
        hits.entry(key.to_string()).or_default().push(now);
        let mut swept = self.swept.lock().unwrap();
        if now.duration_since(*swept) >= self.window {
            hits.retain(|_, times| times.iter().any(|t| now.duration_since(*t) < self.window));
            *swept = now;
        }
    }

    pub fn clear(&self, key: &str) {
        self.hits.lock().unwrap().remove(key);
    }

    /// How many keys it holds now.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.hits.lock().unwrap().len()
    }
}

/// The key login failures are counted under: the email and the caller's
/// address together, so a stranger's wrong passwords don't lock the owner
/// out (#215).
pub fn login_key(email: &str, from: Option<&str>) -> String {
    format!("{email}\0{}", from.unwrap_or("-"))
}

/// The limits the account endpoints keep. The caller's address is the one
/// the edge saw (`iam::forwarded_for`). Every per-address limit is checked
/// before a password is hashed, so a script can't make IAM hash at scale.
pub struct Limits {
    /// Failed logins per email and caller's address ([`login_key`]).
    pub login: Limiter,
    /// Failed logins per email, from anywhere: a much higher ceiling,
    /// against a guess spread over many addresses.
    pub login_email: Limiter,
    /// Logins per caller's address, right or wrong.
    pub login_ip: Limiter,
    /// Sign up and login codes mailed per address. Only the right password
    /// (or a sign up, for an address without an account) mails one, so
    /// nobody else can use these up.
    pub mailed: Limiter,
    /// Reset codes mailed per address, counted apart from [`Self::mailed`]:
    /// anyone can ask for a reset, and that mustn't stop the owner's login
    /// code.
    pub reset_mailed: Limiter,
    /// Resets per caller's address.
    pub reset_ip: Limiter,
    /// Sign ups per address of the caller, as the edge saw it (#202).
    pub signup_ip: Limiter,
    /// Sign ups per email.
    pub signup_email: Limiter,
    /// Passwords hashed or checked here, so a test can tell a limit came
    /// before the hashing.
    hashed: AtomicUsize,
}

impl Limits {
    /// Counts a password hash or check about to run.
    pub fn hashing(&self) {
        self.hashed.fetch_add(1, Ordering::Relaxed);
    }

    /// Passwords hashed or checked so far.
    #[cfg(test)]
    pub fn hashed(&self) -> usize {
        self.hashed.load(Ordering::Relaxed)
    }
}

impl Default for Limits {
    fn default() -> Self {
        let window = Duration::from_secs(15 * 60);
        Self {
            login: Limiter::new(10, window),
            login_email: Limiter::new(100, window),
            login_ip: Limiter::new(30, window),
            mailed: Limiter::new(5, window),
            reset_mailed: Limiter::new(5, window),
            reset_ip: Limiter::new(10, window),
            signup_ip: Limiter::new(20, Duration::from_secs(3600)),
            signup_email: Limiter::new(3, Duration::from_secs(3600)),
            hashed: AtomicUsize::new(0),
        }
    }
}

/// A reset for an address without an account keeps no row: its token is
/// made from the secret key and the minute it was asked for, so the code
/// page answers it as it would a live code (wrong, then run out after
/// [`CODE_MINUTES`]) and the caller can't tell, while a script asking for
/// resets to random addresses fills no table (#215).
pub fn decoy_token(secret_key: &str, now: DateTime<Utc>) -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes[..16]);
    let tag = decoy_tag(secret_key, &bytes[..16], now.timestamp() / 60);
    bytes[16..].copy_from_slice(&tag);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Whether `token` is a [`decoy_token`] that hasn't run out.
pub fn live_decoy(secret_key: &str, token: &str, now: DateTime<Utc>) -> bool {
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(token) else {
        return false;
    };
    if bytes.len() != 32 {
        return false;
    }
    let minute = now.timestamp() / 60;
    // Asked for within the last CODE_MINUTES, and not past the minute it
    // runs out in.
    (minute - CODE_MINUTES + 1..=minute)
        .any(|m| bool::from(decoy_tag(secret_key, &bytes[..16], m).ct_eq(&bytes[16..])))
}

fn decoy_tag(secret_key: &str, nonce: &[u8], minute: i64) -> [u8; 16] {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret_key.as_bytes())
        .expect("HMAC takes a key of any length");
    mac.update(b"iam reset decoy\0");
    mac.update(nonce);
    mac.update(&minute.to_be_bytes());
    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    tag
}
/// An email account, as logging in needs it.
#[derive(Debug, Clone)]
pub struct EmailUser {
    pub id: Uuid,
    pub email: String,
    pub password_hash: Option<String>,
}

/// What making an account came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Created {
    Made(Uuid),
    EmailTaken,
    UsernameTaken,
}

/// What picking a username came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Picked {
    Set,
    Taken,
    /// The account has one already, and it never changes.
    HasOne,
}

/// Whether `err` is a unique index turning a row down.
fn taken(err: &sqlx::Error, index: &str) -> bool {
    matches!(err, sqlx::Error::Database(db)
        if db.is_unique_violation() && db.constraint() == Some(index))
}

impl Store {
    /// The user with `email`.
    pub async fn find_email_user(&self, email: &str) -> Result<Option<EmailUser>> {
        let row: Option<(Uuid, String, Option<String>)> =
            sqlx::query_as("SELECT id, email, password_hash FROM users WHERE email = $1")
                .bind(email)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(id, email, password_hash)| EmailUser {
            id,
            email,
            password_hash,
        }))
    }

    /// Who has `username`.
    pub async fn find_username(&self, username: &str) -> Result<Option<Uuid>> {
        Ok(
            sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
                .bind(username)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// A new identity for `email`, with `username`, unless the address or
    /// the name is taken. It holds nothing: what it may do is given.
    pub async fn create_email_user(
        &self,
        email: &str,
        username: Option<&str>,
        password_hash: &str,
        created_at: DateTime<Utc>,
    ) -> Result<Created> {
        let id = Uuid::new_v4();
        let made = sqlx::query(
            "INSERT INTO users (id, email, username, password_hash, created_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(email)
        .bind(username)
        .bind(password_hash)
        .bind(created_at)
        .execute(&self.pool)
        .await;
        match made {
            Ok(_) => Ok(Created::Made(id)),
            Err(err) if taken(&err, "ix_users_email") => Ok(Created::EmailTaken),
            Err(err) if taken(&err, "ix_users_username") => Ok(Created::UsernameTaken),
            Err(err) => Err(err.into()),
        }
    }

    /// Give an account without a username `username`, once: one it has
    /// already never changes.
    pub async fn pick_username(&self, user_id: &Uuid, username: &str) -> Result<Picked> {
        let set = sqlx::query("UPDATE users SET username = $2 WHERE id = $1 AND username IS NULL")
            .bind(user_id)
            .bind(username)
            .execute(&self.pool)
            .await;
        match set {
            Ok(done) if done.rows_affected() == 1 => Ok(Picked::Set),
            Ok(_) => {
                let now: Option<Option<String>> =
                    sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
                        .bind(user_id)
                        .fetch_optional(&self.pool)
                        .await?;
                match now {
                    None => bail!("no user {user_id}"),
                    Some(Some(name)) if name == username => Ok(Picked::Set),
                    Some(_) => Ok(Picked::HasOne),
                }
            }
            Err(err) if taken(&err, "ix_users_username") => Ok(Picked::Taken),
            Err(err) => Err(err.into()),
        }
    }

    /// A new password, every session of the user logged out, and every
    /// login begun with the old password dropped. It uses up what the
    /// break-glass way allowed (`reset_allowed_until`).
    pub async fn set_password(&self, user_id: &Uuid, password_hash: &str) -> Result<()> {
        sqlx::query(
            "UPDATE users SET password_hash = $2, reset_allowed_until = NULL WHERE id = $1",
        )
        .bind(user_id)
        .bind(password_hash)
        .execute(&self.pool)
        .await?;
        for table in ["login_steps", "email_codes"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE user_id = $1"
            )))
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        }
        self.end_sessions(user_id).await
    }

    /// Log the user out everywhere: their sessions, and what sites hold to
    /// get new tokens with.
    pub async fn end_sessions(&self, user_id: &Uuid) -> Result<()> {
        sqlx::query(
            "UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(Utc::now())
        .execute(&self.pool)
        .await?;
        sqlx::query("DELETE FROM refresh_tokens WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// A new challenge: the token goes back to the browser, the code into
    /// the mail.
    pub async fn start_code(&self, p: &Pending) -> Result<(String, String)> {
        let token = token_urlsafe();
        let code = new_code();
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO email_codes
                 (token_hash, purpose, email, user_id, password_hash, username, code_hash,
                  expires_at, created_at, app_checked)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(hash(&token))
        .bind(p.purpose.as_str())
        .bind(&p.email)
        .bind(p.user_id)
        .bind(&p.password_hash)
        .bind(&p.username)
        .bind(code_hash(&token, &code))
        .bind(now + chrono::Duration::minutes(CODE_MINUTES))
        .bind(now)
        .bind(p.app)
        .execute(&self.pool)
        .await?;
        // Clearing out old codes now and then keeps the table small.
        if rand::rng().random_ratio(1, 20) {
            sqlx::query("DELETE FROM email_codes WHERE expires_at < $1")
                .bind(now)
                .execute(&self.pool)
                .await?;
        }
        Ok((token, code))
    }

    /// Check `code` against the challenge `token` names. A right code uses
    /// the challenge up; each wrong one counts, and the last allowed one
    /// ends it.
    pub async fn check_code(&self, token: &str, code: &str) -> Result<Checked> {
        if token.is_empty() {
            return Ok(Checked::Gone);
        }
        let token_hash = hash(token);
        type Row = (
            String,
            String,
            Option<Uuid>,
            Option<String>,
            Option<String>,
            String,
            i32,
            bool,
        );
        let row: Option<Row> = sqlx::query_as(
            "UPDATE email_codes SET attempts = attempts + 1
             WHERE token_hash = $1 AND expires_at > $2 AND attempts < $3
             RETURNING purpose, email, user_id, password_hash, username, code_hash, attempts,
                       app_checked",
        )
        .bind(&token_hash)
        .bind(Utc::now())
        .bind(MAX_TRIES)
        .fetch_optional(&self.pool)
        .await?;
        let Some((purpose, email, user_id, password_hash, username, want, attempts, app)) = row
        else {
            return Ok(Checked::Gone);
        };
        let Some(purpose) = Purpose::parse(&purpose) else {
            bail!("email_codes has a code for {purpose:?}");
        };
        let wrong_or_gone = || {
            if attempts >= MAX_TRIES {
                Checked::Gone
            } else {
                Checked::Wrong
            }
        };
        let got = code_hash(token, &clean_code(code));
        if !bool::from(got.as_bytes().ct_eq(want.as_bytes())) {
            if attempts >= MAX_TRIES {
                sqlx::query("DELETE FROM email_codes WHERE token_hash = $1")
                    .bind(&token_hash)
                    .execute(&self.pool)
                    .await?;
            }
            return Ok(wrong_or_gone());
        }
        // A reset for nobody: its code was never mailed. Should it be
        // guessed anyway, it still only runs out.
        if purpose == Purpose::Reset && user_id.is_none() {
            return Ok(wrong_or_gone());
        }
        // Only one request gets to use it, however many arrive together.
        let used = sqlx::query("DELETE FROM email_codes WHERE token_hash = $1")
            .bind(&token_hash)
            .execute(&self.pool)
            .await?;
        if used.rows_affected() == 0 {
            return Ok(Checked::Gone);
        }
        Ok(Checked::Ok(Pending {
            purpose,
            email,
            user_id,
            password_hash,
            username,
            app,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        for good in ["ada", "a1", "ada-lovelace", "0x", &"a".repeat(USERNAME_MAX)] {
            assert_eq!(username_problem(good), None, "{good}");
        }
        for bad in [
            "",
            "a",
            "-ada",
            "ada-",
            "ad--a",
            "ada_l",
            "ada.l",
            "Ada",
            "adá",
            "admin",
            &"a".repeat(USERNAME_MAX + 1),
        ] {
            assert!(username_problem(bad).is_some(), "{bad}");
        }
        assert_eq!(normalize_username("  Ada "), "ada");
    }

    #[test]
    fn a_console_hash_still_checks() {
        // Made by the console's server/auth.ts for "correct horse battery".
        let console =
            "scrypt$32768$8$1$zxREC_OdG3ab9b9wy1aDoQ$iofY9IrjxUq4zXlK4EbMZHsR__LMqySBLVsyfxx6gpU";
        assert!(verify_password("correct horse battery", console));
        assert!(!verify_password("correct horse batter", console));
        let stored = hash_password("correct horse battery").unwrap();
        assert!(stored.starts_with("scrypt$32768$8$1$"));
        assert!(verify_password("correct horse battery", &stored));
        assert!(!verify_password("x", "bcrypt$whatever"));
    }

    #[test]
    fn passwords_are_normalized() {
        let stored = hash_password("cafe\u{301} au lait!").unwrap();
        assert!(verify_password("caf\u{e9} au lait!", &stored));
    }

    #[test]
    fn signup_checks() {
        assert_eq!(signup_problem("a@b.co", "0123456789"), None);
        assert!(signup_problem("a@b", "0123456789").is_some());
        assert!(signup_problem("a b@c.de", "0123456789").is_some());
        assert!(signup_problem("a@.de", "0123456789").is_some());
        assert!(signup_problem("a@b.co", "short").is_some());
        assert_eq!(normalize_email("  Ada@Example.COM "), "ada@example.com");
    }

    #[test]
    fn codes_are_six_digits_and_forgiving() {
        for _ in 0..100 {
            let code = new_code();
            assert_eq!(code.len(), 6);
            assert!(code.bytes().all(|b| b.is_ascii_digit()));
        }
        assert_eq!(clean_code(" 123-456 "), "123456");
    }

    #[test]
    fn the_limiter_counts_in_its_window() {
        let limiter = Limiter::new(2, Duration::from_secs(60));
        assert!(!limiter.blocked("a"));
        limiter.fail("a");
        limiter.fail("a");
        assert!(limiter.blocked("a"));
        assert!(!limiter.blocked("b"));
        limiter.clear("a");
        assert!(!limiter.blocked("a"));
    }

    #[test]
    fn the_limiter_forgets_old_keys() {
        let limiter = Limiter::new(2, Duration::from_millis(20));
        for n in 0..100 {
            limiter.fail(&format!("user{n}@example.com"));
        }
        std::thread::sleep(Duration::from_millis(30));
        limiter.fail("ada@example.com");
        assert_eq!(limiter.len(), 1);
    }

    #[test]
    fn a_decoy_lives_as_long_as_a_code() {
        let now = Utc::now();
        let token = decoy_token("key", now);
        assert_eq!(token.len(), token_urlsafe().len());
        assert!(live_decoy("key", &token, now));
        assert!(live_decoy(
            "key",
            &token,
            now + chrono::Duration::minutes(CODE_MINUTES - 1)
        ));
        assert!(!live_decoy(
            "key",
            &token,
            now + chrono::Duration::minutes(CODE_MINUTES)
        ));
        assert!(!live_decoy("another key", &token, now));
        assert!(!live_decoy("key", &token_urlsafe(), now));
        assert!(!live_decoy("key", "", now));
    }
}
