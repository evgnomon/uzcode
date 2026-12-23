// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Sign up's bot check (#202): a proof of work, made and checked here, so
//! no third party sees who signs up and nothing loads from another site.
//!
//! It speaks ALTCHA's wire format (https://altcha.org, MIT). IAM picks a
//! random salt carrying an expiry and a secret number up to `maxnumber`,
//! and hands out `SHA-256(salt + number)` with an HMAC of it. The browser
//! finds the number by trying them all (`pages/captcha.js`, in a Web
//! Worker) and posts back base64 JSON of the lot. The HMAC says the
//! challenge is ours; the salt can't be changed without a new preimage, so
//! its expiry holds; and each challenge is taken once
//! (`Store::spend_challenge`).
//!
//! The HMAC key is made from IAM's secret key (iam/iam-secret in the
//! cluster), so every instance checks what any of them handed out.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// How long a challenge works once handed out.
pub const MINUTES: i64 = 20;

/// The highest secret number, unless `UZ_IAM_CAPTCHA_MAX_NUMBER` says
/// otherwise: about 100 000 hashes on average, a fraction of a second in a
/// browser, a second or so on a slow phone.
pub const MAX_NUMBER: u64 = 200_000;

const ALGORITHM: &str = "SHA-256";

/// What `GET /auth/challenge` hands out.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Challenge {
    pub algorithm: String,
    pub challenge: String,
    pub maxnumber: u64,
    pub salt: String,
    pub signature: String,
}

/// What the browser sends back, as base64 JSON.
#[derive(Debug, Serialize, Deserialize)]
struct Solution {
    algorithm: String,
    challenge: String,
    number: u64,
    salt: String,
    signature: String,
}

/// Why a solution isn't taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    Missing,
    Wrong,
    Expired,
}

impl Problem {
    pub fn message(self) -> &'static str {
        match self {
            Problem::Missing => {
                "Your browser didn't finish checking you're not a bot. Reload the page and try again."
            }
            Problem::Wrong => "That bot check didn't work out. Reload the page and try again.",
            Problem::Expired => "That bot check ran out. Try again and we'll make a new one.",
        }
    }
}

/// A solution that holds: its challenge, to take once, and when it ends.
#[derive(Debug)]
pub struct Solved {
    pub challenge: String,
    pub expires: DateTime<Utc>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn digest(salt: &str, number: u64) -> String {
    hex(&Sha256::digest(format!("{salt}{number}").as_bytes()))
}

fn sign(secret_key: &str, challenge: &str) -> String {
    let mut key = Hmac::<Sha256>::new_from_slice(secret_key.as_bytes())
        .expect("HMAC takes a key of any length");
    key.update(b"iam.clusterlean.com sign-up challenge key");
    let key = key.finalize().into_bytes();
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("HMAC takes a key of any length");
    mac.update(challenge.as_bytes());
    hex(&mac.finalize().into_bytes())
}

/// A new challenge, working until `expires`.
pub fn make(secret_key: &str, max_number: u64, expires: DateTime<Utc>) -> Challenge {
    let mut rng = rand::rng();
    let mut salt = [0u8; 12];
    rng.fill_bytes(&mut salt);
    let salt = format!("{}?expires={}", hex(&salt), expires.timestamp());
    let number = rng.random_range(0..=max_number.max(1));
    let challenge = digest(&salt, number);
    Challenge {
        algorithm: ALGORITHM.to_string(),
        signature: sign(secret_key, &challenge),
        challenge,
        maxnumber: max_number.max(1),
        salt,
    }
}

/// A new challenge, working for [`MINUTES`] from now.
pub fn issue(secret_key: &str, max_number: u64) -> Challenge {
    make(
        secret_key,
        max_number,
        Utc::now() + Duration::minutes(MINUTES),
    )
}

/// When the salt says its challenge runs out.
fn expiry(salt: &str) -> Option<DateTime<Utc>> {
    let (_, params) = salt.split_once('?')?;
    let seconds = params
        .split('&')
        .find_map(|pair| pair.strip_prefix("expires="))?
        .parse()
        .ok()?;
    DateTime::from_timestamp(seconds, 0)
}

/// Whether `payload` solves a challenge IAM handed out that's still live.
/// It says nothing of whether it was taken before.
pub fn check(secret_key: &str, payload: &str, now: DateTime<Utc>) -> Result<Solved, Problem> {
    let payload = payload.trim();
    if payload.is_empty() {
        return Err(Problem::Missing);
    }
    let bytes = STANDARD.decode(payload).map_err(|_| Problem::Wrong)?;
    let solution: Solution = serde_json::from_slice(&bytes).map_err(|_| Problem::Wrong)?;
    let signature = sign(secret_key, &solution.challenge);
    let ours: bool = signature
        .as_bytes()
        .ct_eq(solution.signature.as_bytes())
        .into();
    if solution.algorithm != ALGORITHM || !ours {
        return Err(Problem::Wrong);
    }
    if digest(&solution.salt, solution.number) != solution.challenge {
        return Err(Problem::Wrong);
    }
    let expires = expiry(&solution.salt).ok_or(Problem::Wrong)?;
    if expires <= now {
        return Err(Problem::Expired);
    }
    Ok(Solved {
        challenge: solution.challenge,
        expires,
    })
}

/// What a browser does: the number, by trying them all, as the payload
/// sign up takes.
#[cfg(test)]
pub fn solve(challenge: &Challenge) -> Option<String> {
    let number =
        (0..=challenge.maxnumber).find(|n| digest(&challenge.salt, *n) == challenge.challenge)?;
    Some(payload(challenge, number))
}

/// The payload for `challenge` with `number`, right or not.
#[cfg(test)]
pub fn payload(challenge: &Challenge, number: u64) -> String {
    let solution = Solution {
        algorithm: challenge.algorithm.clone(),
        challenge: challenge.challenge.clone(),
        number,
        salt: challenge.salt.clone(),
        signature: challenge.signature.clone(),
    };
    STANDARD.encode(serde_json::to_vec(&solution).unwrap())
}

#[cfg(test)]
mod unit {
    use super::*;

    const KEY: &str = "test-key";

    #[test]
    fn solved_checks_out() {
        let challenge = issue(KEY, 500);
        let payload = solve(&challenge).unwrap();
        let solved = check(KEY, &payload, Utc::now()).unwrap();
        assert_eq!(solved.challenge, challenge.challenge);
    }

    #[test]
    fn wrong_ones_dont() {
        let challenge = issue(KEY, 500);
        let payload = solve(&challenge).unwrap();
        assert_eq!(check(KEY, "", Utc::now()).unwrap_err(), Problem::Missing);
        assert_eq!(
            check(KEY, "not base64!", Utc::now()).unwrap_err(),
            Problem::Wrong
        );
        // Another key's.
        assert_eq!(
            check("other", &payload, Utc::now()).unwrap_err(),
            Problem::Wrong
        );
        // A number that isn't it.
        let number = (0..=500)
            .find(|n| digest(&challenge.salt, *n) == challenge.challenge)
            .unwrap();
        let wrong = super::payload(&challenge, number + 1);
        assert_eq!(check(KEY, &wrong, Utc::now()).unwrap_err(), Problem::Wrong);
        // Past its time.
        let later = Utc::now() + Duration::minutes(MINUTES + 1);
        assert_eq!(check(KEY, &payload, later).unwrap_err(), Problem::Expired);
    }

    #[test]
    fn a_moved_expiry_breaks_it() {
        let mut challenge = issue(KEY, 500);
        let number = (0..=500)
            .find(|n| digest(&challenge.salt, *n) == challenge.challenge)
            .unwrap();
        let (random, _) = challenge.salt.split_once('?').unwrap();
        challenge.salt = format!("{random}?expires=99999999999");
        let moved = payload(&challenge, number);
        assert_eq!(check(KEY, &moved, Utc::now()).unwrap_err(), Problem::Wrong);
    }
}
