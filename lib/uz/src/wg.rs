// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! WireGuard's handshake, the first half of it: enough to ask a host
//! whether it has the private key of a public one, and knows us. `uz bastion
//! replace` (#127) asks a new bastion that at its own address, while your
//! tunnel still goes to the old one.
//!
//! Nothing but a host with the key, that has us as a peer, answers: the
//! protocol is silent to anyone else. No tunnel comes of it.
//!
//! <https://www.wireguard.com/protocol/>, by its names.

use anyhow::{Context, Result, bail};
use base64::Engine;
use blake2::digest::{Mac, consts::U16};
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey, StaticSecret};

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const INITIATION: usize = 148;
const RESPONSE: usize = 92;

type Key = [u8; 32];

fn hash(parts: &[&[u8]]) -> Key {
    let mut h = Blake2s256::new();
    for part in parts {
        Digest::update(&mut h, part);
    }
    h.finalize().into()
}

fn hmac(key: &Key, parts: &[&[u8]]) -> Key {
    let pad = |with: u8| {
        let mut block = [with; 64];
        for (b, k) in block.iter_mut().zip(key) {
            *b ^= k;
        }
        block
    };
    let mut inner = vec![];
    inner.extend(pad(0x36));
    for part in parts {
        inner.extend_from_slice(part);
    }
    hash(&[&pad(0x5c), &hash(&[&inner])])
}

/// `KDF1` to `KDF3`: the first three keys, of which a step takes what it
/// needs.
fn kdf(chain: &Key, input: &[u8]) -> (Key, Key, Key) {
    let seed = hmac(chain, &[input]);
    let one = hmac(&seed, &[&[1]]);
    let two = hmac(&seed, &[&one, &[2]]);
    let three = hmac(&seed, &[&two, &[3]]);
    (one, two, three)
}

fn mac1(responder: &PublicKey, message: &[u8]) -> Result<[u8; 16]> {
    let key = hash(&[LABEL_MAC1, responder.as_bytes()]);
    let mut mac = <Blake2sMac<U16> as Mac>::new_from_slice(&key).context("the MAC's key")?;
    Mac::update(&mut mac, message);
    Ok(mac.finalize().into_bytes().into())
}

fn seal(key: &Key, text: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    ChaCha20Poly1305::new(&(*key).into())
        .encrypt(&Nonce::default(), Payload { msg: text, aad })
        .map_err(|_| anyhow::anyhow!("sealing the handshake failed"))
}

fn open(key: &Key, sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    ChaCha20Poly1305::new(&(*key).into())
        .decrypt(&Nonce::default(), Payload { msg: sealed, aad })
        .ok()
}

fn dh(secret: &StaticSecret, public: &PublicKey) -> Key {
    secret.diffie_hellman(public).to_bytes()
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    Ok(bytes)
}

/// A key as `wg` writes it: 32 bytes in base64.
pub fn key(text: &str) -> Result<Key> {
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .context("not a WireGuard key (32 bytes in base64)")
}

/// The public key of `private`, as `wg` writes it.
pub fn public_key(private: &str) -> Result<String> {
    let public = PublicKey::from(&StaticSecret::from(key(private)?));
    Ok(base64::engine::general_purpose::STANDARD.encode(public.as_bytes()))
}

/// The seconds and nanoseconds since the epoch, as TAI64N.
fn tai64n(now: Duration) -> [u8; 12] {
    let mut stamp = [0u8; 12];
    stamp[..8].copy_from_slice(&(0x4000_0000_0000_000a + now.as_secs()).to_be_bytes());
    stamp[8..].copy_from_slice(&now.subsec_nanos().to_be_bytes());
    stamp
}

/// A handshake we started.
struct Started {
    message: Vec<u8>,
    index: [u8; 4],
    ours: StaticSecret,
    ephemeral: StaticSecret,
    chain: Key,
    hash: Key,
}

fn start(ours: Key, theirs: Key, now: Duration) -> Result<Started> {
    let (ours, theirs) = (StaticSecret::from(ours), PublicKey::from(theirs));
    let ephemeral = StaticSecret::from(random::<32>()?);
    let index = random::<4>()?;
    let public = PublicKey::from(&ephemeral);

    let chain = hash(&[CONSTRUCTION]);
    let h = hash(&[&hash(&[&chain, IDENTIFIER]), theirs.as_bytes()]);
    let h = hash(&[&h, public.as_bytes()]);
    let (chain, _, _) = kdf(&chain, public.as_bytes());
    let (chain, k, _) = kdf(&chain, &dh(&ephemeral, &theirs));
    let who = seal(&k, PublicKey::from(&ours).as_bytes(), &h)?;
    let h = hash(&[&h, &who]);
    let (chain, k, _) = kdf(&chain, &dh(&ours, &theirs));
    let when = seal(&k, &tai64n(now), &h)?;
    let h = hash(&[&h, &when]);

    let mut message = vec![1, 0, 0, 0];
    message.extend(index);
    message.extend(public.as_bytes());
    message.extend(who);
    message.extend(when);
    let mac = mac1(&theirs, &message)?;
    message.extend(mac);
    message.extend([0u8; 16]);
    debug_assert_eq!(message.len(), INITIATION);
    Ok(Started {
        message,
        index,
        ours,
        ephemeral,
        chain,
        hash: h,
    })
}

impl Started {
    /// Whether `answer` is the response of who we asked for.
    fn answered(&self, answer: &[u8]) -> bool {
        if answer.len() != RESPONSE || answer[..4] != [2, 0, 0, 0] || answer[8..12] != self.index {
            return false;
        }
        let Ok(theirs) = <Key>::try_from(&answer[12..44]) else {
            return false;
        };
        let theirs = PublicKey::from(theirs);
        let h = hash(&[&self.hash, theirs.as_bytes()]);
        let (chain, _, _) = kdf(&self.chain, theirs.as_bytes());
        let (chain, _, _) = kdf(&chain, &dh(&self.ephemeral, &theirs));
        let (chain, _, _) = kdf(&chain, &dh(&self.ours, &theirs));
        // No preshared key: zeros.
        let (_, t, k) = kdf(&chain, &[0; 32]);
        let h = hash(&[&h, &t]);
        open(&k, &answer[44..60], &h).is_some()
    }
}

/// Ask `at` once whether it has the private half of `theirs` and knows
/// `ours` (a private key) as a peer; an error says it didn't answer within
/// `patience`.
pub async fn asks(ours: &str, theirs: &str, at: SocketAddr, patience: Duration) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let started = start(key(ours)?, key(theirs)?, now)?;
    let local = if at.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = tokio::net::UdpSocket::bind(local).await?;
    socket.connect(at).await?;
    socket.send(&started.message).await?;
    let answer = async {
        let mut buffer = [0u8; 256];
        loop {
            let n = socket.recv(&mut buffer).await?;
            if started.answered(&buffer[..n]) {
                return Ok::<(), std::io::Error>(());
            }
        }
    };
    match tokio::time::timeout(patience, answer).await {
        Ok(result) => result.with_context(|| format!("asking {at}")),
        Err(_) => bail!("{at} doesn't answer a WireGuard handshake for {theirs}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The other half: what a host with `ours` that knows `peer` answers.
    fn respond(ours: Key, peer: &PublicKey, message: &[u8]) -> Option<Vec<u8>> {
        let ours = StaticSecret::from(ours);
        let public = PublicKey::from(&ours);
        if message.len() != INITIATION || mac1(&public, &message[..116]).ok()? != message[116..132]
        {
            return None;
        }
        let theirs = PublicKey::from(<Key>::try_from(&message[8..40]).ok()?);
        let chain = hash(&[CONSTRUCTION]);
        let h = hash(&[&hash(&[&chain, IDENTIFIER]), public.as_bytes()]);
        let h = hash(&[&h, theirs.as_bytes()]);
        let (chain, _, _) = kdf(&chain, theirs.as_bytes());
        let (chain, k, _) = kdf(&chain, &dh(&ours, &theirs));
        let who = open(&k, &message[40..88], &h)?;
        if who != peer.as_bytes() {
            return None;
        }
        let h = hash(&[&h, &message[40..88]]);
        let (chain, k, _) = kdf(&chain, &dh(&ours, peer));
        open(&k, &message[88..116], &h)?;
        let h = hash(&[&h, &message[88..116]]);

        let ephemeral = StaticSecret::from([9; 32]);
        let mine = PublicKey::from(&ephemeral);
        let h = hash(&[&h, mine.as_bytes()]);
        let (chain, _, _) = kdf(&chain, mine.as_bytes());
        let (chain, _, _) = kdf(&chain, &dh(&ephemeral, &theirs));
        let (chain, _, _) = kdf(&chain, &dh(&ephemeral, peer));
        let (_, t, k) = kdf(&chain, &[0; 32]);
        let h = hash(&[&h, &t]);
        let mut answer = vec![2, 0, 0, 0, 7, 7, 7, 7];
        answer.extend(&message[4..8]);
        answer.extend(mine.as_bytes());
        answer.extend(seal(&k, &[], &h).ok()?);
        answer.extend([0u8; 32]);
        Some(answer)
    }

    fn public(private: Key) -> PublicKey {
        PublicKey::from(&StaticSecret::from(private))
    }

    #[test]
    fn only_the_host_with_the_key_that_knows_us_answers() {
        let (us, bastion, stranger) = ([1; 32], [2; 32], [3; 32]);
        let now = Duration::from_secs(1_800_000_000);
        let started = start(us, public(bastion).to_bytes(), now).unwrap();
        let answer = respond(bastion, &public(us), &started.message).unwrap();
        assert!(started.answered(&answer));

        // Another key, or a bastion that doesn't have us as a peer: silence.
        assert!(respond(stranger, &public(us), &started.message).is_none());
        assert!(respond(bastion, &public(stranger), &started.message).is_none());
        // An answer to another handshake, or one that was changed.
        let other = start(us, public(bastion).to_bytes(), now).unwrap();
        assert!(!other.answered(&answer));
        let mut changed = answer.clone();
        changed[50] ^= 1;
        assert!(!started.answered(&changed));
    }

    #[test]
    fn hmac_is_the_one_everybody_has() {
        // RFC 2104 with BLAKE2s, checked against Python's hmac.
        let mac = hmac(&[7; 32], &[b"uz", b"code"]);
        assert_eq!(
            mac.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "118927383eae09b057655913b55ade5359a7fd1411d55ce87573d0c6758a0eb8"
        );
    }

    /// Against a real WireGuard, whose interface has THEIRS and a peer with
    /// OURS: `UZ_WG_TEST="OURS THEIRS 127.0.0.1:51999" cargo test -p uz
    /// --lib wg:: -- --ignored` (OURS private, THEIRS public).
    #[tokio::test]
    #[ignore = "needs a WireGuard interface"]
    async fn the_kernels_wireguard_answers() {
        let given = std::env::var("UZ_WG_TEST").unwrap();
        let words: Vec<&str> = given.split_whitespace().collect();
        let [ours, theirs, at] = words[..] else {
            panic!("OURS THEIRS ADDRESS")
        };
        let at = at.parse().unwrap();
        let patience = Duration::from_secs(2);
        asks(ours, theirs, at, patience).await.unwrap();
        let stranger = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
        assert!(asks(stranger, theirs, at, patience).await.is_err());
    }

    #[test]
    fn keys_read_as_wg_writes_them() {
        assert!(key("nope").is_err());
        // RFC 7748's Alice.
        assert_eq!(
            public_key("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=").unwrap(),
            "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
        );
    }
}
