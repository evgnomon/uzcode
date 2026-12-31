// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The authenticator app, every account's second factor (#300): TOTP (RFC
//! 6238, six digits every 30 seconds), and the recovery codes that stand in
//! for it.
//!
//! - An app is on only once a first code of it was typed in right
//!   ([`Store::finish_setup`]). It can be replaced, never turned off; only
//!   the break-glass way takes it away (`uz-iam iam app EMAIL remove`).
//! - A code works once: the 30 seconds of the last one taken are kept, and
//!   only a later one is taken after it. [`MAX_WRONG`] wrong ones within
//!   [`WRONG_MINUTES`] and the account takes none until those have passed.
//!   It takes the password, the mailed code or a session to try one, so a
//!   stranger can't lock the owner out this way.
//! - [`RECOVERY_CODES`] recovery codes, shown once, each good once.
//! - The secret is encrypted in the database, and the recovery codes are
//!   keyed hashes, both with keys made from `UZ_IAM_SECRET_KEY`, which
//!   isn't in the database ([`Keys`]). What's encrypted is bound to its
//!   account, so a row copied to another account opens nothing there.
//!
//! A login or reset that waits for the app's code, or for an app to be set
//! up, is a row of `login_steps` ([`Step`]) and a token in a cookie: no
//! session, so it opens nothing else. What comes next is one decision, for
//! every way in ([`next`]).

use anyhow::{Context, Result, anyhow, bail};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::{DateTime, Duration, Utc};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use qrcodegen::{QrCode, QrCodeEcc};
use rand::RngCore;
use serde::Serialize;
use sha1::Sha1;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::accounts::{CODE_MINUTES, MAX_TRIES, Purpose};
use super::store::{Store, hash, token_urlsafe};

/// How long each of the app's codes is shown.
pub const STEP_SECONDS: i64 = 30;
/// How many codes before and after now's are taken, for a clock that's off.
const SKEW: i64 = 1;
/// The secret's length: SHA-1's output, as RFC 4226 recommends.
const SECRET_LEN: usize = 20;
/// Wrong codes an account takes within [`WRONG_MINUTES`].
pub const MAX_WRONG: i32 = 10;
pub const WRONG_MINUTES: i64 = 60;
/// How long setting up an app may take.
pub const SETUP_MINUTES: i64 = 30;
/// How many recovery codes an account gets.
pub const RECOVERY_CODES: usize = 10;
/// How long `uz-iam iam app EMAIL allow-reset` holds.
pub const ALLOW_RESET_MINUTES: i64 = 60;

/// The letters of a recovery code (Crockford's): none looks like another.
const LETTERS: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
/// A recovery code's length: 60 bits.
const RECOVERY_LEN: usize = 12;
const NONCE_LEN: usize = 24;

fn hmac256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// The keys the secrets are encrypted and the recovery codes hashed with.
pub struct Keys {
    seal: [u8; 32],
    recovery: [u8; 32],
}

impl Keys {
    pub fn new(secret_key: &str) -> Self {
        let made = |what: &[u8]| hmac256(secret_key.as_bytes(), &[what]);
        Keys {
            seal: made(b"iam authenticator secret 1\0"),
            recovery: made(b"iam recovery code 1\0"),
        }
    }

    /// `secret` encrypted for `user_id`: the nonce, then the ciphertext.
    fn seal(&self, user_id: &Uuid, secret: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce);
        let payload = Payload {
            msg: secret,
            aad: user_id.as_bytes(),
        };
        let sealed = XChaCha20Poly1305::new(&self.seal.into())
            .encrypt(&XNonce::from(nonce), payload)
            .map_err(|_| anyhow!("encrypting an authenticator's secret"))?;
        Ok([&nonce[..], &sealed].concat())
    }

    fn open(&self, user_id: &Uuid, sealed: &[u8]) -> Result<Vec<u8>> {
        let (nonce, sealed) = sealed
            .split_first_chunk::<NONCE_LEN>()
            .context("an authenticator's secret is cut short")?;
        let payload = Payload {
            msg: sealed,
            aad: user_id.as_bytes(),
        };
        XChaCha20Poly1305::new(&self.seal.into())
            .decrypt(&XNonce::from(*nonce), payload)
            .map_err(|_| {
                anyhow!("an authenticator's secret doesn't open: is UZ_IAM_SECRET_KEY another?")
            })
    }

    fn recovery_hash(&self, user_id: &Uuid, code: &str) -> String {
        hmac256(&self.recovery, &[user_id.as_bytes(), code.as_bytes()])
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// The app's code for `secret` in the 30 seconds numbered `step`.
pub fn code_at(secret: &[u8], step: i64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC takes a key of any length");
    mac.update(&step.to_be_bytes());
    let sum = mac.finalize().into_bytes();
    let at = usize::from(sum[19] & 0xf);
    let number = u32::from_be_bytes([sum[at] & 0x7f, sum[at + 1], sum[at + 2], sum[at + 3]]);
    format!("{:06}", number % 1_000_000)
}

/// Which 30 seconds `now` is in.
pub fn step_of(now: DateTime<Utc>) -> i64 {
    now.timestamp().div_euclid(STEP_SECONDS)
}

/// The latest step, around `now`, whose code is `code`.
fn matching_step(secret: &[u8], code: &str, now: DateTime<Utc>) -> Option<i64> {
    let step = step_of(now);
    (step - SKEW..=step + SKEW)
        .rev()
        .find(|s| bool::from(code_at(secret, *s).as_bytes().ct_eq(code.as_bytes())))
}

/// What was typed in, read as the app's code or as a recovery code.
#[derive(PartialEq, Eq)]
enum Typed {
    App(String),
    Recovery(String),
}

/// Spaces and dashes don't matter, nor capitals, nor an O for a 0.
fn read(typed: &str) -> Typed {
    let plain: String = typed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_lowercase() {
            'o' => '0',
            'i' | 'l' => '1',
            c => c,
        })
        .collect();
    if plain.len() == 6 && plain.bytes().all(|b| b.is_ascii_digit()) {
        Typed::App(plain)
    } else {
        Typed::Recovery(plain)
    }
}

fn new_recovery_code() -> String {
    let mut bytes = [0u8; RECOVERY_LEN];
    rand::rng().fill_bytes(&mut bytes);
    // 32 letters: each byte's low five bits pick one evenly.
    bytes
        .iter()
        .map(|b| char::from(LETTERS[usize::from(b & 31)]))
        .collect()
}

/// `abcd-efgh-jkmn`, easier to read and copy.
fn in_fours(code: &str, between: &str) -> String {
    let letters: Vec<char> = code.chars().collect();
    letters
        .chunks(4)
        .map(|four| four.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(between)
}

/// What the setup page shows of a new secret. Only ever sent to the browser
/// setting the app up, never logged.
#[derive(Serialize)]
pub struct Shown {
    /// The secret as text, in fours, for typing in.
    pub secret: String,
    /// The link an app on this very device opens.
    pub uri: String,
    pub qr: Qr,
}

/// A QR code as an SVG path in a square `size` wide, its margin included.
#[derive(Serialize)]
pub struct Qr {
    pub size: i32,
    pub path: String,
}

/// The light margin a QR code needs around it.
const QR_MARGIN: i32 = 4;

pub fn shown(secret: &[u8], email: &str, brand: &str) -> Result<Shown> {
    // Percent-encoded all through: apps show a `+` as it is.
    let plain = |text: &str| {
        url::form_urlencoded::byte_serialize(text.as_bytes())
            .collect::<String>()
            .replace('+', "%20")
    };
    let text = BASE32_NOPAD.encode(secret);
    let (issuer, email) = (plain(brand), plain(email));
    let uri = format!(
        "otpauth://totp/{issuer}:{email}?secret={text}&issuer={issuer}&algorithm=SHA1&digits=6&period={STEP_SECONDS}"
    );
    let qr = QrCode::encode_text(&uri, QrCodeEcc::Medium)
        .map_err(|err| anyhow!("the authenticator's QR code: {err}"))?;
    let mut path = String::new();
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                path += &format!("M{},{}h1v1h-1z", x + QR_MARGIN, y + QR_MARGIN);
            }
        }
    }
    Ok(Shown {
        secret: in_fours(&text, " "),
        uri,
        qr: Qr {
            size: qr.size() + 2 * QR_MARGIN,
            path,
        },
    })
}

/// What's said of an account's app: on its page, in its download and by
/// `uz-iam iam`. Never the secret or a code.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Authenticator {
    pub set_up_at: DateTime<Utc>,
    pub recovery_codes_left: i64,
}

/// How a code that was typed in did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tried {
    /// The app's code, or a recovery code, which leaves so many.
    App,
    Recovery {
        left: i64,
    },
    Wrong,
    /// Right once, and used already.
    Used,
    /// Too many wrong ones; none is looked at for a while.
    Locked,
    /// The account has no app.
    NoApp,
}

/// How finishing a setup went.
pub enum Finished {
    /// The app is on; the recovery codes, to show once.
    Done {
        codes: Vec<String>,
        replaced: bool,
    },
    Wrong,
    /// It ran out, or another was begun since.
    Gone,
    /// The account got (or lost) its app some other way meanwhile.
    Changed,
}

/// How far a login, sign up or reset has come.
#[derive(Clone)]
pub struct Progress {
    pub purpose: Purpose,
    pub user_id: Uuid,
    pub email: String,
    /// A reset's new password's hash, set once everything is right.
    pub password_hash: Option<String>,
    /// The mailed code was right.
    pub mailed: bool,
    /// The app's code (or a recovery code) was.
    pub app: bool,
}

/// What an account is, as far as [`next`] goes by it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Standing {
    pub has_app: bool,
    /// It turned the extra mailed code on.
    pub mail_code: bool,
    /// Its first app may not be set up after a reset: it holds staff
    /// permissions or `work.approve`, and the break-glass way hasn't
    /// allowed it.
    pub guarded: bool,
}

/// What a login, sign up or reset takes next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    MailedCode,
    AppCode,
    SetUp,
    /// A reset that would open a guarded account with the mailbox alone.
    Refused,
    LetIn,
}

/// What comes next. The one place that decides who gets a session.
///
/// A login asks for the app's code before mailing one, so only who has both
/// the password and the app makes a mail go out. A reset asks for the
/// mailed code first: it answers the same for an address without an
/// account, so nothing about the account may show before that.
///
/// `required`: every account has to have an app (`UZ_IAM_APP_REQUIRED`).
pub fn next(p: &Progress, s: Standing, required: bool) -> Next {
    let reset = p.purpose == Purpose::Reset;
    if !p.mailed && (reset || !s.has_app) {
        return Next::MailedCode;
    }
    if s.has_app {
        return match (p.app, s.mail_code && !p.mailed) {
            (false, _) => Next::AppCode,
            (true, true) => Next::MailedCode,
            (true, false) => Next::LetIn,
        };
    }
    if reset && s.guarded {
        return Next::Refused;
    }
    if required { Next::SetUp } else { Next::LetIn }
}

/// What a [`Progress`] kept in `login_steps` waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    App,
    SetUp,
}

impl Step {
    fn as_str(self) -> &'static str {
        match self {
            Step::App => "app",
            Step::SetUp => "setup",
        }
    }

    /// How long it waits.
    pub fn minutes(self) -> i64 {
        match self {
            Step::App => CODE_MINUTES,
            Step::SetUp => SETUP_MINUTES,
        }
    }
}

/// The mails that tell the owner something changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    SetUp,
    Replaced,
    RecoveryCode { left: i64 },
}

/// `(subject, text)` of the mail for `notice`.
pub fn notice(notice: Notice, brand: &str, public_url: &str) -> (String, String) {
    let (subject, what) = match notice {
        Notice::SetUp => (
            format!("An authenticator app is set up on your {brand} account"),
            "An authenticator app was just set up on your account. From now on logging in, and \
             setting a new password, takes a code from it."
                .to_string(),
        ),
        Notice::Replaced => (
            format!("The authenticator app of your {brand} account was replaced"),
            "Another authenticator app was just set up on your account. The one before it, and \
             the recovery codes that came with it, no longer work."
                .to_string(),
        ),
        Notice::RecoveryCode { left } => (
            format!("A recovery code was used on your {brand} account"),
            format!(
                "One of your recovery codes was just used in place of a code from your \
                 authenticator app. It won't work again; you have {left} left. You can make new \
                 ones on your account page."
            ),
        ),
    };
    (
        subject,
        format!(
            "Hi,\n\n{what}\n\nIf this was you, there's nothing to do.\n\nIf it wasn't, someone \
             may be in your account: set a new password at {public_url}/reset, and write to \
             us.\n\n{brand}\n"
        ),
    )
}

/// Whether the wrong codes counted since `since` still count.
fn still_counts(since: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    since.is_some_and(|since| now - since < Duration::minutes(WRONG_MINUTES))
}

impl Store {
    /// The app of `user_id`, once it has one.
    pub async fn authenticator(&self, user_id: &Uuid) -> Result<Option<Authenticator>> {
        Ok(sqlx::query_as(
            "SELECT a.set_up_at,
                    (SELECT count(*) FROM recovery_codes r
                      WHERE r.user_id = a.user_id AND r.used_at IS NULL) AS recovery_codes_left
               FROM authenticators a WHERE a.user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Whether `user_id` wants a mailed code at login too.
    pub async fn mail_code(&self, user_id: &Uuid) -> Result<bool> {
        let on: Option<bool> = sqlx::query_scalar("SELECT mail_code FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(on.unwrap_or(false))
    }

    pub async fn set_mail_code(&self, user_id: &Uuid, on: bool) -> Result<()> {
        sqlx::query("UPDATE users SET mail_code = $2 WHERE id = $1")
            .bind(user_id)
            .bind(on)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// What [`next`] goes by for `user_id`.
    pub async fn standing(&self, user_id: &Uuid) -> Result<Standing> {
        let row: Option<(bool, bool, bool)> = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM authenticators a WHERE a.user_id = u.id),
                    u.mail_code,
                    COALESCE(u.reset_allowed_until > $2, false)
               FROM users u WHERE u.id = $1",
        )
        .bind(user_id)
        .bind(Utc::now())
        .fetch_optional(&self.pool)
        .await?;
        let Some((has_app, mail_code, allowed)) = row else {
            bail!("no user {user_id}");
        };
        let held = self.permissions(user_id).await?;
        let powerful =
            held.contains("work.approve") || iam::STAFF_ONLY.iter().any(|p| held.contains(*p));
        Ok(Standing {
            has_app,
            mail_code,
            guarded: powerful && !allowed,
        })
    }

    /// Checks what was typed in against the app of `user_id`, or its
    /// recovery codes, and uses it up when it's right. One at a time per
    /// account, so a code can't be used twice by two requests at once.
    pub async fn try_code(
        &self,
        keys: &Keys,
        user_id: &Uuid,
        typed: &str,
        now: DateTime<Utc>,
    ) -> Result<Tried> {
        let mut tx = self.pool.begin().await?;
        type Row = (Vec<u8>, i64, i32, Option<DateTime<Utc>>);
        let row: Option<Row> = sqlx::query_as(
            "SELECT secret, last_step, wrong, wrong_since FROM authenticators
              WHERE user_id = $1 FOR UPDATE",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((sealed, last_step, wrong, since)) = row else {
            return Ok(Tried::NoApp);
        };
        let counts = still_counts(since, now);
        if counts && wrong >= MAX_WRONG {
            return Ok(Tried::Locked);
        }
        let tried = match read(typed) {
            Typed::App(code) => {
                let secret = keys.open(user_id, &sealed)?;
                match matching_step(&secret, &code, now) {
                    None => Tried::Wrong,
                    Some(step) if step <= last_step => Tried::Used,
                    Some(step) => {
                        sqlx::query("UPDATE authenticators SET last_step = $2 WHERE user_id = $1")
                            .bind(user_id)
                            .bind(step)
                            .execute(&mut *tx)
                            .await?;
                        Tried::App
                    }
                }
            }
            Typed::Recovery(code) => {
                let code_hash = keys.recovery_hash(user_id, &code);
                let used: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
                    "SELECT used_at FROM recovery_codes WHERE user_id = $1 AND code_hash = $2",
                )
                .bind(user_id)
                .bind(&code_hash)
                .fetch_optional(&mut *tx)
                .await?;
                match used {
                    None => Tried::Wrong,
                    Some(Some(_)) => Tried::Used,
                    Some(None) => {
                        sqlx::query(
                            "UPDATE recovery_codes SET used_at = $3
                              WHERE user_id = $1 AND code_hash = $2",
                        )
                        .bind(user_id)
                        .bind(&code_hash)
                        .bind(now)
                        .execute(&mut *tx)
                        .await?;
                        let left = sqlx::query_scalar(
                            "SELECT count(*) FROM recovery_codes
                              WHERE user_id = $1 AND used_at IS NULL",
                        )
                        .bind(user_id)
                        .fetch_one(&mut *tx)
                        .await?;
                        Tried::Recovery { left }
                    }
                }
            }
        };
        // A right one doesn't clear the count: the owner logging in would
        // hand whoever is guessing a fresh set of tries.
        if matches!(tried, Tried::Wrong | Tried::Used) {
            let (wrong, since) = if counts {
                (wrong + 1, since)
            } else {
                (1, Some(now))
            };
            sqlx::query(
                "UPDATE authenticators SET wrong = $2, wrong_since = $3 WHERE user_id = $1",
            )
            .bind(user_id)
            .bind(wrong)
            .bind(since)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(tried)
    }

    /// Begins setting up an app for `user_id`, for whoever holds the token
    /// `holder`; the new secret, to show them. One begun before is dropped;
    /// an app the account has keeps working until this one is on.
    pub async fn start_setup(
        &self,
        keys: &Keys,
        user_id: &Uuid,
        holder: &str,
        replaces: bool,
    ) -> Result<Vec<u8>> {
        let mut secret = vec![0u8; SECRET_LEN];
        rand::rng().fill_bytes(&mut secret);
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO authenticator_setups
                 (user_id, holder_hash, secret, replaces, expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (user_id) DO UPDATE
                SET holder_hash = EXCLUDED.holder_hash, secret = EXCLUDED.secret,
                    replaces = EXCLUDED.replaces, expires_at = EXCLUDED.expires_at,
                    created_at = EXCLUDED.created_at",
        )
        .bind(user_id)
        .bind(hash(holder))
        .bind(keys.seal(user_id, &secret)?)
        .bind(replaces)
        .bind(now + Duration::minutes(SETUP_MINUTES))
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(secret)
    }

    /// Turns the app `holder` was setting up on, once `code` is one of its
    /// codes: it takes the old one's place, with new recovery codes, and
    /// every login that was waiting on the old one is dropped.
    pub async fn finish_setup(
        &self,
        keys: &Keys,
        user_id: &Uuid,
        holder: &str,
        code: &str,
        now: DateTime<Utc>,
    ) -> Result<Finished> {
        let mut tx = self.pool.begin().await?;
        let row: Option<(Vec<u8>, bool)> = sqlx::query_as(
            "SELECT secret, replaces FROM authenticator_setups
              WHERE user_id = $1 AND holder_hash = $2 AND expires_at > $3 FOR UPDATE",
        )
        .bind(user_id)
        .bind(hash(holder))
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((sealed, replaces)) = row else {
            return Ok(Finished::Gone);
        };
        let secret = keys.open(user_id, &sealed)?;
        let step = match read(code) {
            Typed::App(code) => matching_step(&secret, &code, now),
            Typed::Recovery(_) => None,
        };
        let Some(step) = step else {
            return Ok(Finished::Wrong);
        };
        // The code that proved it is used up with it.
        let on = if replaces {
            "UPDATE authenticators SET secret = $2, last_step = $3, set_up_at = $4
              WHERE user_id = $1"
        } else {
            "INSERT INTO authenticators (user_id, secret, last_step, set_up_at)
             VALUES ($1, $2, $3, $4) ON CONFLICT (user_id) DO NOTHING"
        };
        let on = sqlx::query(on)
            .bind(user_id)
            .bind(&sealed)
            .bind(step)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        if on.rows_affected() == 0 {
            return Ok(Finished::Changed);
        }
        for table in ["authenticator_setups", "login_steps"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE user_id = $1"
            )))
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("DELETE FROM email_codes WHERE user_id = $1 AND purpose = 'login'")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        let codes = renew_codes(&mut tx, keys, user_id, now).await?;
        tx.commit().await?;
        Ok(Finished::Done {
            codes,
            replaced: replaces,
        })
    }

    /// New recovery codes for `user_id`, to show once; the ones before stop
    /// working.
    pub async fn new_recovery_codes(&self, keys: &Keys, user_id: &Uuid) -> Result<Vec<String>> {
        let mut tx = self.pool.begin().await?;
        let codes = renew_codes(&mut tx, keys, user_id, Utc::now()).await?;
        tx.commit().await?;
        Ok(codes)
    }

    /// Takes the app of `user_id` and its recovery codes away: the
    /// break-glass way only. Whether it had one.
    pub async fn remove_authenticator(&self, user_id: &Uuid) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        for table in ["authenticator_setups", "login_steps", "recovery_codes"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE user_id = $1"
            )))
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        }
        let gone = sqlx::query("DELETE FROM authenticators WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(gone > 0)
    }

    /// Lets one reset by `user_id` set up its first app until `until`,
    /// whatever it holds: the break-glass way only.
    pub async fn allow_reset(&self, user_id: &Uuid, until: DateTime<Utc>) -> Result<()> {
        sqlx::query("UPDATE users SET reset_allowed_until = $2 WHERE id = $1")
            .bind(user_id)
            .bind(until)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Keeps `p` until its `step` is done; the token goes into the cookie.
    pub async fn start_step(&self, step: Step, p: &Progress) -> Result<String> {
        let token = token_urlsafe();
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO login_steps
                 (token_hash, step, purpose, user_id, password_hash, mailed, expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(hash(&token))
        .bind(step.as_str())
        .bind(p.purpose.as_str())
        .bind(p.user_id)
        .bind(&p.password_hash)
        .bind(p.mailed)
        .bind(now + Duration::minutes(step.minutes()))
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(token)
    }

    /// What `token` keeps, when it's waiting for `step`. For the app's code
    /// this counts as a try, and there are [`MAX_TRIES`].
    pub async fn step(&self, step: Step, token: &str) -> Result<Option<Progress>> {
        type Row = (String, Uuid, String, Option<String>, bool);
        let row: Option<Row> = sqlx::query_as(
            "UPDATE login_steps s SET attempts = s.attempts + $4
               FROM users u
              WHERE s.token_hash = $1 AND s.step = $2 AND s.expires_at > $3
                AND s.attempts < $5 AND u.id = s.user_id
             RETURNING s.purpose, s.user_id, u.email, s.password_hash, s.mailed",
        )
        .bind(hash(token))
        .bind(step.as_str())
        .bind(Utc::now())
        .bind(i32::from(step == Step::App))
        .bind(MAX_TRIES)
        .fetch_optional(&self.pool)
        .await?;
        let Some((purpose, user_id, email, password_hash, mailed)) = row else {
            return Ok(None);
        };
        let Some(purpose) = Purpose::parse(&purpose) else {
            bail!("login_steps has a step of {purpose:?}");
        };
        Ok(Some(Progress {
            purpose,
            user_id,
            email,
            password_hash,
            mailed,
            app: false,
        }))
    }

    /// Uses the step `token` up; false when another request did.
    pub async fn end_step(&self, token: &str) -> Result<bool> {
        let gone = sqlx::query("DELETE FROM login_steps WHERE token_hash = $1")
            .bind(hash(token))
            .execute(&self.pool)
            .await?;
        Ok(gone.rows_affected() == 1)
    }
}

async fn renew_codes(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    keys: &Keys,
    user_id: &Uuid,
    now: DateTime<Utc>,
) -> Result<Vec<String>> {
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| new_recovery_code()).collect();
    for code in &codes {
        sqlx::query(
            "INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES ($1, $2, $3)",
        )
        .bind(user_id)
        .bind(keys.recovery_hash(user_id, code))
        .bind(now)
        .execute(&mut **tx)
        .await?;
    }
    Ok(codes.iter().map(|c| in_fours(c, "-")).collect())
}

/// The secret in a setup page's answer, for the tests' authenticator app.
#[cfg(test)]
pub fn secret_of(shown: &str) -> Vec<u8> {
    BASE32_NOPAD
        .decode(shown.replace(' ', "").as_bytes())
        .expect("base32")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_rfc_6238s() {
        // Appendix B's SHA-1 vectors, cut to six digits.
        let secret = b"12345678901234567890";
        for (at, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
        ] {
            let now = DateTime::from_timestamp(at, 0).unwrap();
            assert_eq!(code_at(secret, step_of(now)), code);
            assert_eq!(matching_step(secret, code, now), Some(step_of(now)));
            // A clock half a minute off is fine; one of minutes isn't.
            let late = now + Duration::seconds(STEP_SECONDS);
            assert_eq!(matching_step(secret, code, late), Some(step_of(now)));
            let later = now + Duration::seconds(3 * STEP_SECONDS);
            assert_eq!(matching_step(secret, code, later), None);
        }
    }

    #[test]
    fn a_secret_opens_only_with_its_key_and_for_its_account() {
        let (keys, ada, eve) = (Keys::new("key"), Uuid::new_v4(), Uuid::new_v4());
        let secret = b"twenty bytes of it!!";
        let sealed = keys.seal(&ada, secret).unwrap();
        assert!(!sealed.windows(secret.len()).any(|w| w == secret));
        assert_ne!(sealed, keys.seal(&ada, secret).unwrap(), "a nonce each");
        assert_eq!(keys.open(&ada, &sealed).unwrap(), secret);
        assert!(keys.open(&eve, &sealed).is_err());
        assert!(Keys::new("another").open(&ada, &sealed).is_err());
        assert!(keys.open(&ada, &sealed[..10]).is_err());
    }

    #[test]
    fn recovery_codes_read_however_theyre_typed() {
        let code = new_recovery_code();
        assert_eq!(code.len(), RECOVERY_LEN);
        assert!(code.bytes().all(|b| LETTERS.contains(&b)));
        let shown = in_fours(&code, "-");
        assert_eq!(shown.len(), RECOVERY_LEN + 2);
        for typed in [
            shown.clone(),
            shown.to_uppercase(),
            shown.replace('-', " "),
            shown.replace('0', "O").replace('1', "l"),
        ] {
            assert!(read(&typed) == Typed::Recovery(code.clone()), "{typed}");
        }
        assert!(read(" 123 456 ") == Typed::App("123456".into()));
        let keys = Keys::new("key");
        let (ada, eve) = (Uuid::new_v4(), Uuid::new_v4());
        assert_ne!(
            keys.recovery_hash(&ada, &code),
            keys.recovery_hash(&eve, &code)
        );
    }

    #[test]
    fn the_setup_page_shows_what_an_app_reads() {
        let secret = [7u8; SECRET_LEN];
        let shown = shown(&secret, "ada+x@example.com", "Ada & Co").unwrap();
        assert_eq!(secret_of(&shown.secret), secret);
        let text = shown.secret.replace(' ', "");
        assert_eq!(
            shown.uri,
            format!(
                "otpauth://totp/Ada%20%26%20Co:ada%2Bx%40example.com?secret={text}\
                 &issuer=Ada%20%26%20Co&algorithm=SHA1&digits=6&period=30"
            )
        );
        assert!(shown.qr.size > 2 * QR_MARGIN);
        assert!(shown.qr.path.starts_with("M4,4h1v1h-1z"));
    }

    fn at(purpose: Purpose, mailed: bool, app: bool) -> Progress {
        Progress {
            purpose,
            user_id: Uuid::nil(),
            email: String::new(),
            password_hash: None,
            mailed,
            app,
        }
    }

    /// Every way there is to a session, for every kind of account.
    #[test]
    fn nobody_gets_in_without_a_second_factor() {
        use Purpose::{Login, Reset, Signup};
        for bits in 0..64u8 {
            let bit = |n: u8| bits & (1 << n) != 0;
            let (mailed, app, required) = (bit(0), bit(1), bit(2));
            let s = Standing {
                has_app: bit(3),
                mail_code: bit(4),
                guarded: bit(5),
            };
            for purpose in [Signup, Login, Reset] {
                let next = next(&at(purpose, mailed, app), s, required);
                let why =
                    format!("{purpose:?} mailed {mailed} app {app} required {required} {s:?}");
                if next != Next::LetIn {
                    continue;
                }
                if s.has_app {
                    assert!(app, "{why}");
                    assert!(mailed || !(s.mail_code || purpose == Reset), "{why}");
                } else {
                    assert!(mailed && !required, "{why}");
                    assert!(purpose != Reset || !s.guarded, "{why}");
                }
            }
        }
    }

    #[test]
    fn what_comes_next() {
        use Purpose::{Login, Reset, Signup};
        let none = Standing::default();
        let has = Standing {
            has_app: true,
            ..none
        };
        let both = Standing {
            mail_code: true,
            ..has
        };
        let guarded = Standing {
            guarded: true,
            ..none
        };
        for (p, s, want) in [
            // The app's code, and that's it.
            (at(Login, false, false), has, Next::AppCode),
            (at(Login, false, true), has, Next::LetIn),
            // With the mailed code turned on, after the app's.
            (at(Login, false, false), both, Next::AppCode),
            (at(Login, false, true), both, Next::MailedCode),
            (at(Login, true, true), both, Next::LetIn),
            // A mailed code never replaces the app's.
            (at(Login, true, false), both, Next::AppCode),
            // From before apps: a mailed code, then an app.
            (at(Login, false, false), none, Next::MailedCode),
            (at(Login, true, false), none, Next::SetUp),
            (at(Login, true, false), guarded, Next::SetUp),
            (at(Signup, true, false), none, Next::SetUp),
            // A reset: the mailed code first, whoever it is.
            (at(Reset, false, false), has, Next::MailedCode),
            (at(Reset, false, false), none, Next::MailedCode),
            (at(Reset, true, false), has, Next::AppCode),
            (at(Reset, true, true), has, Next::LetIn),
            (at(Reset, true, false), none, Next::SetUp),
            (at(Reset, true, false), guarded, Next::Refused),
        ] {
            assert_eq!(
                next(&p, s, true),
                want,
                "{:?} mailed {} app {} {s:?}",
                p.purpose,
                p.mailed,
                p.app
            );
        }
        // Where it isn't mandatory: a mailed code for who has no app, but for the
        // guarded reset.
        assert_eq!(next(&at(Login, true, false), none, false), Next::LetIn);
        assert_eq!(next(&at(Signup, true, false), none, false), Next::LetIn);
        assert_eq!(next(&at(Reset, true, false), guarded, false), Next::Refused);
        assert_eq!(next(&at(Login, false, false), has, false), Next::AppCode);
    }

    #[test]
    fn the_mails_say_what_happened_and_no_code() {
        for (what, says) in [
            (Notice::SetUp, "set up"),
            (Notice::Replaced, "replaced"),
            (Notice::RecoveryCode { left: 9 }, "9 left"),
        ] {
            let (subject, text) = notice(what, "Clusterlean", "https://iam.example.com");
            assert!(format!("{subject} {text}").contains(says), "{subject}");
            assert!(text.contains("https://iam.example.com/reset"));
        }
    }
}
