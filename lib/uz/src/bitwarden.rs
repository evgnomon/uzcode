// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! A small client for the password vault ([`vaultwarden`], #262): what
//! `vault-sync` reads an organization's items with (#265), and `uz kube
//! vault` puts them there with (#266).
//!
//! The server only ever has ciphertext, so the keys are worked out here, as
//! the Bitwarden apps do:
//!
//! * The master password and the email make the master key (PBKDF2). Hashed
//!   once more it's what logs in; stretched (HKDF), it opens the account's
//!   own 64-byte key.
//! * That key opens the account's private RSA key, and with that each
//!   organization's key, which the member who confirmed the account
//!   encrypted to its public key.
//! * An organization's key opens its collections' names and its items, or
//!   the key an item has of its own.
//!
//! It's for accounts made here ([`register`]), which use PBKDF2 and no
//! second step: a person logs in with the Bitwarden apps.
//!
//! [`vaultwarden`]: crate::kube::roles::vaultwarden

use aes::Aes256;
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Method;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rsa::rand_core::OsRng;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::time::Duration;
use zeroize::Zeroizing;

/// PBKDF2's rounds for the accounts made here: Bitwarden's default.
const ITERATIONS: u32 = 600_000;
/// What the server is told this is: Bitwarden's command line on Linux, and
/// a version new enough to be shown every kind of item.
const DEVICE_TYPE: &str = "25";
const CLIENT_VERSION: &str = "2026.11.0";

/// A symmetric key: 32 bytes to encrypt with and 32 to authenticate.
#[derive(Clone)]
pub struct Key(Zeroizing<[u8; 64]>);

impl Key {
    pub fn generate() -> Result<Key> {
        let mut bytes = Zeroizing::new([0u8; 64]);
        fill(&mut bytes[..])?;
        Ok(Key(bytes))
    }

    fn from_bytes(bytes: &[u8]) -> Result<Key> {
        let bytes: [u8; 64] = bytes
            .try_into()
            .map_err(|_| anyhow!("a key of {} bytes, not 64", bytes.len()))?;
        Ok(Key(Zeroizing::new(bytes)))
    }

    /// The master key, stretched: HKDF-Expand for each half.
    fn stretched(master: &[u8; 32]) -> Key {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&mac(master, &[b"enc", &[1]]));
        out[32..].copy_from_slice(&mac(master, &[b"mac", &[1]]));
        Key(out)
    }

    /// `2.<iv>|<ciphertext>|<mac>`: AES-256-CBC, then HMAC-SHA256.
    pub fn seal(&self, plain: &[u8]) -> Result<String> {
        let mut iv = [0u8; 16];
        fill(&mut iv)?;
        let sealed = cbc::Encryptor::<Aes256>::new_from_slices(&self.0[..32], &iv)
            .map_err(|_| anyhow!("the key's size"))?
            .encrypt_padded_vec::<Pkcs7>(plain);
        let tag = mac(&self.0[32..], &[&iv, &sealed]);
        Ok(format!(
            "2.{}|{}|{}",
            B64.encode(iv),
            B64.encode(&sealed),
            B64.encode(tag)
        ))
    }

    pub fn open(&self, sealed: &str) -> Result<Zeroizing<Vec<u8>>> {
        let parts: Vec<&str> = sealed
            .strip_prefix("2.")
            .context("encrypted in a way this doesn't know")?
            .split('|')
            .collect();
        let [iv, text, tag] = parts[..] else {
            bail!("ciphertext with a part missing");
        };
        let (iv, text, tag) = (B64.decode(iv)?, B64.decode(text)?, B64.decode(tag)?);
        let mut check = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.0[32..])
            .map_err(|_| anyhow!("the key's size"))?;
        check.update(&iv);
        check.update(&text);
        check
            .verify_slice(&tag)
            .map_err(|_| anyhow!("not encrypted with this key"))?;
        cbc::Decryptor::<Aes256>::new_from_slices(&self.0[..32], &iv)
            .map_err(|_| anyhow!("the initialization vector's size"))?
            .decrypt_padded_vec::<Pkcs7>(&text)
            .map(Zeroizing::new)
            .map_err(|_| anyhow!("damaged ciphertext"))
    }

    fn open_text(&self, sealed: &Value) -> Result<String> {
        let plain = self.open(sealed.as_str().context("no ciphertext")?)?;
        Ok(String::from_utf8(plain.to_vec())?)
    }
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key");
    for part in parts {
        m.update(part);
    }
    m.finalize().into_bytes().into()
}

fn fill(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes).map_err(|e| anyhow!("random bytes: {e}"))
}

/// The master key and the hash that logs in.
fn master(email: &str, password: &str, iterations: u32) -> (Zeroizing<[u8; 32]>, String) {
    let salt = email.trim().to_lowercase();
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        salt.as_bytes(),
        iterations,
        &mut key[..],
    );
    let mut hash = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(&key[..], password.as_bytes(), 1, &mut hash);
    (key, B64.encode(hash))
}

/// `4.<ciphertext>`: RSA-OAEP with SHA-1, how an organization's key goes to
/// a member.
fn seal_to(public: &RsaPublicKey, plain: &[u8]) -> Result<String> {
    let sealed = public.encrypt(&mut OsRng, Oaep::new::<sha1::Sha1>(), plain)?;
    Ok(format!("4.{}", B64.encode(sealed)))
}

fn open_with(private: &RsaPrivateKey, sealed: &str) -> Result<Zeroizing<Vec<u8>>> {
    let text = sealed
        .strip_prefix("4.")
        .context("encrypted in a way this doesn't know")?;
    private
        .decrypt(Oaep::new::<sha1::Sha1>(), &B64.decode(text)?)
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("not encrypted to this account"))
}

/// An account's login, as `vault-sync`'s Secret and this desktop's keyring
/// keep it.
#[derive(Clone, Serialize, Deserialize)]
pub struct Login {
    pub server: String,
    pub email: String,
    pub password: String,
    /// The same one each time, or the server mails about a new device.
    pub device: String,
}

/// A random UUID (version 4).
fn uuid() -> Result<String> {
    let mut b = [0u8; 16];
    fill(&mut b)?;
    b[6] = b[6] & 0x0f | 0x40;
    b[8] = b[8] & 0x3f | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok([
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..],
    ]
    .join("-"))
}

fn client() -> Result<reqwest::Client> {
    let _ = rustls_graviola::default_provider().install_default();
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("uzcode")
        .build()?)
}

async fn answer(what: &str, response: reqwest::Response) -> Result<Value> {
    let status = response.status();
    let text = response.text().await?;
    if status.is_success() {
        return Ok(serde_json::from_str(&text).unwrap_or(Value::Null));
    }
    // Its own message, never the whole body.
    let said: Value = serde_json::from_str(&text).unwrap_or_default();
    let message = [
        &said["errorModel"]["message"],
        &said["ErrorModel"]["Message"],
        &said["message"],
    ]
    .into_iter()
    .find_map(Value::as_str)
    .unwrap_or_default();
    bail!("{what}: {status} {message}")
}

/// An invitation to an organization, from the link it's mailed as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    pub server: String,
    pub email: String,
    pub organization: String,
    pub member: String,
    token: String,
    /// The invited address has an account already.
    pub known: bool,
}

impl Invite {
    pub fn parse(link: &str) -> Result<Invite> {
        let (server, query) = link
            .trim()
            .split_once("/#/accept-organization/?")
            .context("not a link to accept an invitation with")?;
        let query = reqwest::Url::parse(&format!("https://invite.invalid/?{query}"))?;
        let all: BTreeMap<String, String> = query.query_pairs().into_owned().collect();
        let get = |k: &str| {
            all.get(k)
                .cloned()
                .with_context(|| format!("the invitation's link has no {k}"))
        };
        Ok(Invite {
            server: server.to_string(),
            email: get("email")?,
            organization: get("organizationId")?,
            member: get("organizationUserId")?,
            token: get("token")?,
            known: all.get("orgUserHasExistingUser").map(String::as_str) == Some("true"),
        })
    }
}

/// Makes the invited account, with a password nobody has seen.
pub async fn register(invite: &Invite) -> Result<Login> {
    let proof = json!({"organizationUserId": invite.member, "orgInviteToken": invite.token});
    register_with(&invite.server, &invite.email, proof).await
}

/// Makes an account, `proof` being what lets it sign up.
pub async fn register_with(server: &str, email: &str, proof: Value) -> Result<Login> {
    let mut random = Zeroizing::new([0u8; 32]);
    fill(&mut random[..])?;
    let login = Login {
        server: server.to_string(),
        email: email.to_string(),
        password: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&random[..]),
        device: uuid()?,
    };
    let (master, hash) = master(&login.email, &login.password, ITERATIONS);
    let user = Key::generate()?;
    let private = RsaPrivateKey::new(&mut OsRng, 2048)?;
    let mut body = json!({
        "email": login.email,
        "masterPasswordHash": hash,
        "userSymmetricKey": Key::stretched(&master).seal(&user.0[..])?,
        "userAsymmetricKeys": {
            "publicKey": B64.encode(private.to_public_key().to_public_key_der()?),
            "encryptedPrivateKey": user.seal(private.to_pkcs8_der()?.as_bytes())?,
        },
        "kdf": 0,
        "kdfIterations": ITERATIONS,
    });
    for (k, v) in proof.as_object().into_iter().flatten() {
        body[k] = v.clone();
    }
    let sent = client()?
        .post(format!("{server}/identity/accounts/register/finish"))
        .json(&body)
        .send()
        .await?;
    answer("making the account", sent).await?;
    Ok(login)
}

#[derive(Clone)]
pub struct Organization {
    pub id: String,
    pub name: String,
    key: Key,
}

impl Organization {
    /// One with a key of its own, for tests that never decrypt.
    #[doc(hidden)]
    pub fn for_tests(id: &str, name: &str) -> Organization {
        Organization {
            id: id.into(),
            name: name.into(),
            key: Key(Zeroizing::new([0; 64])),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collection {
    pub id: String,
    pub organization: String,
    pub name: String,
}

/// An organization's item. Its values are secrets: no `Debug`.
#[derive(Clone)]
pub struct Item {
    pub id: String,
    pub organization: String,
    pub collections: Vec<String>,
    pub name: String,
    pub notes: String,
    /// A login's `username` and `password`, and the custom fields, in the
    /// order the apps show them. A name can be there twice.
    pub values: Vec<(String, Zeroizing<String>)>,
    pub trashed: bool,
    /// A secure note, as [`Session::make_item`] makes them.
    pub note: bool,
}

/// What an account sees of its organizations.
#[derive(Default)]
pub struct Vault {
    pub organizations: Vec<Organization>,
    pub collections: Vec<Collection>,
    pub items: Vec<Item>,
    /// What couldn't be read, by its id.
    pub unreadable: Vec<String>,
}

impl Vault {
    pub fn organization(&self, name: &str) -> Result<&Organization> {
        let mut found = self.organizations.iter().filter(|o| o.name == name);
        let first = found
            .next()
            .with_context(|| format!("the account is in no organization named {name:?}"))?;
        if found.next().is_some() {
            bail!("the account is in two organizations named {name:?}");
        }
        Ok(first)
    }

    pub fn collection(&self, organization: &Organization, name: &str) -> Option<&Collection> {
        self.collections
            .iter()
            .find(|c| c.organization == organization.id && c.name == name)
    }

    /// The items of a collection that aren't in the trash.
    pub fn items_in<'a>(&'a self, collection: &'a Collection) -> impl Iterator<Item = &'a Item> {
        self.items
            .iter()
            .filter(|i| !i.trashed && i.collections.contains(&collection.id))
    }
}

/// A login's `username` and `password`, and the custom fields.
fn values(key: &Key, cipher: &Value) -> Result<Vec<(String, Zeroizing<String>)>> {
    let mut found = Vec::new();
    for name in ["username", "password"] {
        let sealed = &cipher["login"][name];
        if sealed.as_str().is_some_and(|s| !s.is_empty()) {
            found.push((name.to_string(), Zeroizing::new(key.open_text(sealed)?)));
        }
    }
    for field in cipher["fields"].as_array().into_iter().flatten() {
        // A linked field (3) only points at another one.
        if field["type"] == 3 {
            continue;
        }
        let name = key.open_text(&field["name"]).context("a field's name")?;
        let value = match &field["value"] {
            Value::Null => String::new(),
            sealed => key
                .open_text(sealed)
                .with_context(|| format!("the field {name}"))?,
        };
        found.push((name, Zeroizing::new(value)));
    }
    Ok(found)
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn item(organizations: &[Organization], cipher: &Value) -> Result<Item> {
    let organization = text(&cipher["organizationId"]);
    let owner = organizations
        .iter()
        .find(|o| o.id == organization)
        .context("of an organization the account isn't in")?;
    let key = match cipher["key"].as_str() {
        Some(own) => Key::from_bytes(&owner.key.open(own)?)?,
        None => owner.key.clone(),
    };
    Ok(Item {
        id: text(&cipher["id"]),
        collections: cipher["collectionIds"]
            .as_array()
            .into_iter()
            .flatten()
            .map(text)
            .collect(),
        name: key.open_text(&cipher["name"]).context("its name")?,
        notes: match &cipher["notes"] {
            Value::Null => String::new(),
            sealed => key.open_text(sealed).context("its notes")?,
        },
        values: values(&key, cipher)?,
        trashed: !cipher["deletedDate"].is_null(),
        note: cipher["type"] == 2,
        organization,
    })
}

/// What a new item says. Its values become hidden fields.
pub struct NewItem<'a> {
    pub name: &'a str,
    pub notes: &'a str,
    pub values: &'a [(String, Zeroizing<String>)],
}

/// A logged-in account.
pub struct Session {
    http: reqwest::Client,
    server: String,
    token: String,
    /// When the token stops working, in seconds since the epoch.
    until: u64,
    private: RsaPrivateKey,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

impl Session {
    /// The session, to be kept where the account's login is: it opens as
    /// much, for as long as its token works.
    pub fn save(&self) -> Result<Zeroizing<String>> {
        let private = self.private.to_pkcs8_der()?;
        Ok(Zeroizing::new(
            json!({
                "server": self.server,
                "token": self.token,
                "until": self.until,
                "private": B64.encode(private.as_bytes()),
            })
            .to_string(),
        ))
    }

    /// A session [`save`](Self::save) kept, `None` when `login`'s server
    /// doesn't take it any more. It saves a login, of which the server takes
    /// some ten a minute.
    pub async fn resume(login: &Login, saved: &[u8]) -> Option<Session> {
        let saved: Value = serde_json::from_slice(saved).ok()?;
        let until = saved["until"].as_u64()?;
        let server = login.server.trim_end_matches('/');
        if saved["server"] != server || until < now() + 300 {
            return None;
        }
        let private = Zeroizing::new(B64.decode(saved["private"].as_str()?).ok()?);
        let session = Session {
            http: client().ok()?,
            server: server.to_string(),
            token: text(&saved["token"]),
            until,
            private: RsaPrivateKey::from_pkcs8_der(&private).ok()?,
        };
        session
            .call(Method::GET, "accounts/revision-date", None)
            .await
            .ok()?;
        Some(session)
    }

    /// Logs in. The server takes some ten logins a minute from one address,
    /// so it may have to wait for its turn.
    pub async fn login(login: &Login) -> Result<Session> {
        for _ in 0..4 {
            match Self::login_once(login).await {
                Err(e) if e.to_string().contains(" 429 ") => {
                    tokio::time::sleep(Duration::from_secs(20)).await;
                }
                other => return other,
            }
        }
        Self::login_once(login).await
    }

    async fn login_once(login: &Login) -> Result<Session> {
        let http = client()?;
        let server = login.server.trim_end_matches('/').to_string();
        let asked = http
            .post(format!("{server}/identity/accounts/prelogin"))
            .json(&json!({"email": login.email}))
            .send()
            .await?;
        let kdf = answer("asking how to log in", asked).await?;
        if kdf["kdf"] != 0 {
            bail!("{} isn't an account made here", login.email);
        }
        let iterations = kdf["kdfIterations"]
            .as_u64()
            .and_then(|i| u32::try_from(i).ok())
            .context("no PBKDF2 rounds")?;
        let (master, hash) = master(&login.email, &login.password, iterations);
        let sent = http
            .post(format!("{server}/identity/connect/token"))
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .form(&[
                ("grant_type", "password"),
                ("username", &login.email),
                ("password", &hash),
                ("scope", "api offline_access"),
                ("client_id", "cli"),
                ("device_type", DEVICE_TYPE),
                ("device_identifier", &login.device),
                ("device_name", "uzcode"),
            ])
            .send()
            .await?;
        let got = answer(&format!("logging in as {}", login.email), sent).await?;
        let user = Key::stretched(&master)
            .open(got["Key"].as_str().context("the login has no key")?)
            .context("the account's key")?;
        let private = Key::from_bytes(&user)?
            .open(got["PrivateKey"].as_str().context("no private key")?)
            .context("the account's private key")?;
        Ok(Session {
            http,
            server,
            token: text(&got["access_token"]),
            until: now() + got["expires_in"].as_u64().unwrap_or_default(),
            private: RsaPrivateKey::from_pkcs8_der(&private)
                .map_err(|_| anyhow!("the account's private key is damaged"))?,
        })
    }

    /// One request to `/api/<path>`.
    pub async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        let what = format!("{method} /api/{path}");
        let mut request = self
            .http
            .request(method, format!("{}/api/{path}", self.server))
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .bearer_auth(&self.token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        answer(&what, request.send().await?).await
    }

    pub async fn vault(&self) -> Result<Vault> {
        let all = self
            .call(Method::GET, "sync?excludeDomains=true", None)
            .await?;
        let mut vault = Vault::default();
        let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
        for o in list(&all["profile"]["organizations"]) {
            // Not confirmed yet, so there's no key.
            let Some(sealed) = o["key"].as_str().filter(|k| !k.is_empty()) else {
                continue;
            };
            let name = text(&o["name"]);
            let key = open_with(&self.private, sealed)
                .and_then(|k| Key::from_bytes(&k))
                .with_context(|| format!("the key of the organization {name}"))?;
            vault.organizations.push(Organization {
                id: text(&o["id"]),
                name,
                key,
            });
        }
        for c in list(&all["collections"]) {
            let organization = text(&c["organizationId"]);
            let name = vault
                .organizations
                .iter()
                .find(|o| o.id == organization)
                .context("of an organization the account isn't in")
                .and_then(|o| o.key.open_text(&c["name"]));
            match name {
                Ok(name) => vault.collections.push(Collection {
                    id: text(&c["id"]),
                    organization,
                    name,
                }),
                Err(e) => vault
                    .unreadable
                    .push(format!("collection {}: {e:#}", text(&c["id"]))),
            }
        }
        for c in list(&all["ciphers"]) {
            if c["organizationId"].is_null() {
                continue;
            }
            match item(&vault.organizations, &c) {
                Ok(item) => vault.items.push(item),
                Err(e) => vault
                    .unreadable
                    .push(format!("item {}: {e:#}", text(&c["id"]))),
            }
        }
        Ok(vault)
    }

    pub async fn accept(&self, invite: &Invite) -> Result<()> {
        let path = format!(
            "organizations/{}/users/{}/accept",
            invite.organization, invite.member
        );
        self.call(Method::POST, &path, Some(json!({"token": invite.token})))
            .await
            .map(|_| ())
    }

    /// Makes a collection, which the members in `readers` can read.
    pub async fn make_collection(
        &self,
        organization: &Organization,
        name: &str,
        readers: &[String],
    ) -> Result<Collection> {
        let users: Vec<Value> = readers
            .iter()
            .map(|id| json!({"id": id, "readOnly": true, "hidePasswords": false, "manage": false}))
            .collect();
        let made = self
            .call(
                Method::POST,
                &format!("organizations/{}/collections", organization.id),
                Some(json!({
                    "name": organization.key.seal(name.as_bytes())?,
                    "groups": [],
                    "users": users,
                })),
            )
            .await?;
        Ok(Collection {
            id: text(&made["id"]),
            organization: organization.id.clone(),
            name: name.to_string(),
        })
    }

    fn cipher(organization: &Organization, new: &NewItem) -> Result<Value> {
        let key = &organization.key;
        let mut fields = Vec::new();
        for (name, value) in new.values {
            fields.push(json!({
                "type": 1,
                "name": key.seal(name.as_bytes())?,
                "value": key.seal(value.as_bytes())?,
                "linkedId": null,
            }));
        }
        Ok(json!({
            "type": 2,
            "secureNote": {"type": 0},
            "organizationId": organization.id,
            "name": key.seal(new.name.as_bytes())?,
            "notes": key.seal(new.notes.as_bytes())?,
            "fields": fields,
            "favorite": false,
            "reprompt": 0,
        }))
    }

    /// Makes an item in `collection`: its id.
    pub async fn make_item(
        &self,
        organization: &Organization,
        collection: &Collection,
        new: &NewItem<'_>,
    ) -> Result<String> {
        let body = json!({
            "cipher": Self::cipher(organization, new)?,
            "collectionIds": [collection.id],
        });
        let made = self
            .call(Method::POST, "ciphers/create", Some(body))
            .await?;
        Ok(text(&made["id"]))
    }

    /// Writes an item [`make_item`](Self::make_item) made again.
    pub async fn change_item(
        &self,
        organization: &Organization,
        id: &str,
        new: &NewItem<'_>,
    ) -> Result<()> {
        let body = Self::cipher(organization, new)?;
        self.call(Method::PUT, &format!("ciphers/{id}"), Some(body))
            .await
            .map(|_| ())
    }

    /// The organization's members: id, user id, email and status (0
    /// invited, 1 accepted, 2 confirmed).
    pub async fn members(&self, organization: &Organization) -> Result<Vec<Member>> {
        let path = format!("organizations/{}/users", organization.id);
        let got = self.call(Method::GET, &path, None).await?;
        Ok(got["data"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|m| Member {
                id: text(&m["id"]),
                user: text(&m["userId"]),
                email: text(&m["email"]),
                status: m["status"].as_i64().unwrap_or_default(),
            })
            .collect())
    }

    /// Invites an address as a plain user, who sees the collections they
    /// are given and nothing else.
    pub async fn invite(&self, organization: &Organization, email: &str) -> Result<()> {
        let path = format!("organizations/{}/users/invite", organization.id);
        let body = json!({
            "emails": [email],
            "groups": [],
            "type": 2,
            "collections": [],
            "permissions": {},
        });
        self.call(Method::POST, &path, Some(body)).await.map(|_| ())
    }

    /// Gives a member who accepted the organization's key.
    pub async fn confirm(&self, organization: &Organization, member: &Member) -> Result<()> {
        let path = format!("users/{}/public-key", member.user);
        let got = self.call(Method::GET, &path, None).await?;
        let public = got["publicKey"].as_str().context("no public key")?;
        let public = RsaPublicKey::from_public_key_der(&B64.decode(public)?)
            .map_err(|_| anyhow!("{}'s public key is damaged", member.email))?;
        let path = format!(
            "organizations/{}/users/{}/confirm",
            organization.id, member.id
        );
        let key = seal_to(&public, &organization.key.0[..])?;
        self.call(Method::POST, &path, Some(json!({"key": key})))
            .await
            .map(|_| ())
    }

    /// Makes an organization, whose owner this account is. The server lets
    /// only `vaultwarden_owner` do it.
    pub async fn make_organization(&self, name: &str, email: &str) -> Result<()> {
        let key = Key::generate()?;
        let pair = RsaPrivateKey::new(&mut OsRng, 2048)?;
        let body = json!({
            "name": name,
            "billingEmail": email,
            "collectionName": key.seal(b"Default collection")?,
            "key": seal_to(&self.private.to_public_key(), &key.0[..])?,
            "keys": {
                "publicKey": B64.encode(pair.to_public_key().to_public_key_der()?),
                "encryptedPrivateKey": key.seal(pair.to_pkcs8_der()?.as_bytes())?,
            },
            "planType": 0,
        });
        self.call(Method::POST, "organizations", Some(body))
            .await
            .map(|_| ())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub id: String,
    pub user: String,
    pub email: String,
    pub status: i64,
}

pub const ACCEPTED: i64 = 1;
pub const CONFIRMED: i64 = 2;

#[cfg(test)]
mod tests {
    use super::*;

    fn organization() -> Organization {
        Organization {
            id: "org".into(),
            name: "core".into(),
            key: Key::generate().unwrap(),
        }
    }

    #[test]
    fn a_key_opens_what_it_sealed_and_nothing_else() {
        let key = Key::generate().unwrap();
        let sealed = key.seal("pässword".as_bytes()).unwrap();
        assert_eq!(&key.open(&sealed).unwrap()[..], "pässword".as_bytes());
        assert!(Key::generate().unwrap().open(&sealed).is_err());
        // One changed byte is noticed.
        let mut parts: Vec<String> = sealed.split('|').map(String::from).collect();
        let mut text = B64.decode(&parts[1]).unwrap();
        text[0] ^= 1;
        parts[1] = B64.encode(text);
        assert!(key.open(&parts.join("|")).is_err());
    }

    #[test]
    fn the_master_password_is_worked_out_as_bitwarden_does() {
        // The email is trimmed and in lower case, however it's typed.
        let (a, hash) = master("test@bitwarden.com", "asdfasdf", 100_000);
        let (b, _) = master(" Test@Bitwarden.com ", "asdfasdf", 100_000);
        assert_eq!(a, b);
        assert_eq!(B64.decode(hash).unwrap().len(), 32);
        assert_ne!(&Key::stretched(&a).0[..32], &Key::stretched(&a).0[32..]);
    }

    #[test]
    fn an_item_is_read_with_the_organizations_key_or_its_own() {
        let org = organization();
        let new = NewItem {
            name: "idiomatic-smtp",
            notes: "the course's mail",
            values: &[
                ("SMTP_USER".into(), Zeroizing::new("a@b".into())),
                ("SMTP_PASS".into(), Zeroizing::new(String::new())),
            ],
        };
        let mut cipher = Session::cipher(&org, &new).unwrap();
        cipher["id"] = json!("1");
        cipher["collectionIds"] = json!(["c"]);
        let read = item(std::slice::from_ref(&org), &cipher).unwrap();
        assert_eq!((&*read.name, &*read.notes), (new.name, new.notes));
        assert_eq!(read.values, new.values);
        assert!(!read.trashed);

        // The apps give an item a key of its own.
        let own = Key::generate().unwrap();
        let sealed = json!({
            "id": "2",
            "organizationId": "org",
            "key": org.key.seal(&own.0[..]).unwrap(),
            "name": own.seal(b"x").unwrap(),
            "notes": null,
            "login": {
                "username": own.seal(b"ada").unwrap(),
                "password": own.seal(b"secret").unwrap(),
            },
            "fields": [{"type": 3, "name": own.seal(b"link").unwrap(), "value": null}],
            "deletedDate": "2026-12-29T00:00:00Z",
        });
        let read = item(std::slice::from_ref(&org), &sealed).unwrap();
        let names: Vec<&str> = read.values.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["username", "password"]);
        assert!(read.trashed);

        assert!(item(&[organization()], &cipher).is_err());
    }

    #[test]
    fn an_organizations_key_goes_to_a_member() {
        let private = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let sealed = seal_to(&private.to_public_key(), b"key").unwrap();
        assert_eq!(&open_with(&private, &sealed).unwrap()[..], b"key");
    }

    #[test]
    fn an_invitation_is_read_from_its_link() {
        let link = "https://vault.example.com/#/accept-organization/?organizationId=o\
                    &organizationName=core&organizationUserId=m&email=a%2Bb%40example.com\
                    &initOrganization=false&token=t.o.k&orgUserHasExistingUser=false";
        let invite = Invite::parse(link).unwrap();
        assert_eq!(invite.server, "https://vault.example.com");
        assert_eq!(invite.email, "a+b@example.com");
        assert_eq!((&*invite.organization, &*invite.member), ("o", "m"));
        assert!(!invite.known);
        assert!(Invite::parse("https://vault.example.com/").is_err());
    }
}
