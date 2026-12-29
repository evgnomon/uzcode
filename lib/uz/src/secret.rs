// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The ansible-vault secret store behind `uz secret`.
//!
//! A store named `<name>` is two files in [`dir`]: `<name>.yaml`, encrypted
//! in the ansible-vault format, and `<name>.vault.asc`, that file's vault
//! password, armored and encrypted with `gpg` to the config's `gpg.key`. The
//! unnamed store is `secrets.yaml` with `vault.asc`.
//!
//! With a [`Profile`] active - for a machine that can't open those because
//! the GPG key is somewhere else - the stores are its own, in `<profile>/`
//! and encrypted to its key. Without one they are the shared ones above.
//!
//! The stores are read and written here, without ansible, and stay
//! openable with `ansible-vault`. Vault passwords only live in memory; the
//! plaintext only touches a file while `$EDITOR` has it open.

use crate::password::{self, Charset};
use crate::profile::Profile;
use anyhow::{Context, Result, bail};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// The directory `user`'s own repositories (config, tries, agents) are
/// in: `UZ_SRC_HOME`, or `src_home:` under `uz:` in config.yaml (`~/` is
/// the home directory), else `~/src/github.com/<user>`.
pub fn src_home(user: &str) -> PathBuf {
    match crate::flag::value(None, "--src-home") {
        Some(dir) => crate::chat::expand_home(&dir),
        None => default_src_home(user),
    }
}

/// `~/src/github.com/<user>`.
fn default_src_home(user: &str) -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    PathBuf::from(format!("{home}/src/github.com/{user}"))
}

/// The login name, `$USER`.
fn user() -> String {
    std::env::var("USER").unwrap_or_default()
}

/// `rel` in the user config, `~/.config/uzcode`, or in the config
/// repository `~/src/github.com/$USER/config` while it is not linked
/// there yet. A binary install has only the first. (Not [`src_home`]:
/// that setting is read from this config.)
pub(crate) fn user_config(rel: &str) -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    let path = PathBuf::from(format!("{home}/.config/uzcode/{rel}"));
    if path.exists() {
        path
    } else {
        default_src_home(&user()).join("config").join(rel)
    }
}

/// `secrets` in the user config.
pub fn dir() -> PathBuf {
    user_config("secrets")
}

pub mod needs;
pub mod password_store;
pub mod shared;
pub use password_store::PasswordStore;

/// The desktop keyring, read first wherever it has a password.
static KEYRING: PasswordStore = PasswordStore::Keyring;

/// What [`Store::copy_to_keyring`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Copied {
    /// The keyring had it already.
    Already,
    /// Copied from there.
    From(String),
    /// No password store has one.
    Nowhere,
}

/// The names of the stores the active profile sees, as [`Store::open`]
/// takes them: one per `<name>.yaml` in [`dir`] (or the profile's own
/// `<profile>/`), `secrets.yaml` being the default store, `""`.
pub fn store_names() -> Result<Vec<String>> {
    let profile = Profile::load()?;
    let dir = match &profile.name {
        Some(name) => dir().join(name),
        None => dir(),
    };
    let mut names: Vec<String> = fs::read_dir(&dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            let stem = name.strip_suffix(".yaml")?;
            Some(if stem == "secrets" {
                String::new()
            } else {
                stem.to_string()
            })
        })
        .collect();
    names.sort();
    Ok(names)
}

/// The files making up one store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    /// The ansible-vault encrypted secrets.
    pub secret_file: PathBuf,
    /// The name the password is kept by: `<dir>/<vault_name>.asc` with
    /// gpg, the item's `vault` attribute in the keyring.
    pub vault_name: String,
    /// Where new passwords go, and where one is looked for first.
    passwords: PasswordStore,
    /// The `<vault_name>.asc` a password may still be in when another
    /// store is configured.
    gpg: PasswordStore,
    /// Whether this is a profile's own store.
    profiled: bool,
    /// The name [`shared`] has it by, for a store it may have.
    shared: Option<String>,
}

impl Store {
    /// The store called `name` in `dir`, its password kept with gpg; the
    /// empty name is the default store.
    pub fn new(dir: &Path, name: &str) -> Self {
        let profile = Profile::default();
        let gpg = gpg_store(&profile, dir);
        Store::on(&profile, dir, name, gpg)
    }

    /// The store called `name` as the active profile sees it: in [`dir`],
    /// or in the profile's own `<profile>/`, its password in the configured
    /// [`PasswordStore`].
    pub fn open(name: &str) -> Result<Self> {
        let (profile, dir) = (Profile::load()?, dir());
        let passwords = PasswordStore::configured(&dir, profile.gpg_key.clone())?;
        let mut store = Store::on(&profile, &dir, name, passwords);
        // A profile's stores are for a machine of its own.
        if !store.profiled && shared::context().is_some() {
            store.shared = Some(name.to_string());
        }
        Ok(store)
    }

    /// What the vault has of it, `None` when it's only a file.
    fn in_vault(&self) -> Result<Option<serde_json::Value>> {
        self.shared.as_deref().map_or(Ok(None), shared::get)
    }

    /// Whether there is one: its file, or in the vault.
    pub fn exists(&self) -> bool {
        self.secret_file.is_file() || matches!(self.in_vault(), Ok(Some(_)))
    }

    fn on(profile: &Profile, dir: &Path, name: &str, passwords: PasswordStore) -> Self {
        let (file, vault_name) = match name {
            "" => ("secrets.yaml".to_string(), "vault".to_string()),
            name => (format!("{name}.yaml"), format!("{name}.vault")),
        };
        let prefix = profile
            .name
            .as_ref()
            .map_or(String::new(), |m| format!("{m}/"));
        Store {
            secret_file: dir.join(format!("{prefix}{file}")),
            vault_name: format!("{prefix}{vault_name}"),
            passwords,
            gpg: gpg_store(profile, dir),
            profiled: profile.name.is_some(),
            shared: None,
        }
    }

    /// The password store that has this store's password, the first of
    /// [`Store::holders`]. `None` when none has it.
    fn holder(&self) -> Result<Option<&PasswordStore>> {
        Ok(self.holders()?.into_iter().next())
    }

    /// Every password store that has this store's password, the one to read
    /// it from first: the keyring, which opens without a prompt once you're
    /// logged in (`uz secret keyring sync` puts copies there); then the
    /// configured one; then gpg's `.asc` (from before another was
    /// configured), which needs the GPG key. A keyring that isn't there only
    /// matters when it is the one configured.
    fn holders(&self) -> Result<Vec<&PasswordStore>> {
        let mut found = Vec::new();
        if self.passwords == KEYRING {
            if self.passwords.has(&self.vault_name)? {
                found.push(&self.passwords);
            }
        } else {
            if self.in_keyring() {
                found.push(&KEYRING);
            }
            if self.passwords.has(&self.vault_name)? {
                found.push(&self.passwords);
            }
        }
        if self.passwords != self.gpg && self.gpg.has(&self.vault_name)? {
            found.push(&self.gpg);
        }
        Ok(found)
    }

    /// Whether the keyring has this store's password: it opens with no
    /// prompt, no YubiKey. False where there is no keyring.
    pub fn in_keyring(&self) -> bool {
        // The tests leave the desktop's keyring alone.
        !cfg!(test) && KEYRING.has(&self.vault_name).unwrap_or(false)
    }

    /// Whether the store opens with nobody there: its password is read
    /// from the keyring or a password command, not from gpg, which may need
    /// the GPG key's PIN.
    pub fn unattended(&self) -> Result<bool> {
        if matches!(self.in_vault(), Ok(Some(_))) {
            return Ok(true);
        }
        Ok(self.holder()?.is_some_and(|h| h.kind() != "gpg"))
    }

    /// The store's name for messages: `the default store`, `store 'x'`.
    pub fn label(&self) -> String {
        match self.vault_name.strip_suffix(".vault") {
            Some(name) => format!("store '{name}'"),
            None => match self.vault_name.strip_suffix("vault") {
                Some("") => "the default store".to_string(),
                Some(profile) => format!("the default store of {}", profile.trim_end_matches('/')),
                None => format!("store '{}'", self.vault_name),
            },
        }
    }

    /// Puts a copy of the store's password in the keyring, keeping it where
    /// it is, so the store opens without the GPG key from now on. Reading it
    /// from gpg may ask for the key's PIN, so this is for when the user is
    /// there.
    pub fn copy_to_keyring(&self) -> Result<Copied> {
        if KEYRING.has(&self.vault_name)? {
            return Ok(Copied::Already);
        }
        let Some(from) = self.holder()?.cloned() else {
            return Ok(Copied::Nowhere);
        };
        let password = self.password()?;
        KEYRING.put(&self.vault_name, &password)?;
        match KEYRING.get(&self.vault_name)? {
            Some(back) if *back == *password => {}
            _ => bail!(
                "{} didn't give the password back",
                KEYRING.describe(&self.vault_name)
            ),
        }
        Ok(Copied::From(from.describe(&self.vault_name)))
    }

    fn require(&self) -> Result<()> {
        if self.holder()?.is_none() {
            bail!(
                "no vault password for {} in {}",
                self.label(),
                self.passwords.describe(&self.vault_name)
            );
        }
        if !self.secret_file.is_file() {
            bail!("secret file not found: {}", self.secret_file.display());
        }
        Ok(())
    }

    fn password(&self) -> Result<Zeroizing<Vec<u8>>> {
        let holder = self.holder()?.ok_or_else(|| {
            anyhow::anyhow!(
                "no vault password for {} in {}",
                self.label(),
                self.passwords.describe(&self.vault_name)
            )
        })?;
        let password = holder
            .get(&self.vault_name)
            .and_then(|p| {
                p.ok_or_else(|| anyhow::anyhow!("the vault password went away while reading it"))
            })
            .with_context(|| format!("reading the vault password of {}", self.label()));
        // A password the GPG key gave (a touch, maybe a PIN) goes into the
        // keyring at once, so no store needs the key twice. Best effort: no
        // keyring here only means the next read asks again.
        if let (Ok(password), "gpg") = (&password, holder.kind())
            && !cfg!(test)
            && KEYRING.has(&self.vault_name).is_ok_and(|has| !has)
        {
            let _ = KEYRING.put(&self.vault_name, password);
        }
        if self.profiled || holder.kind() != "gpg" || !password_store::may_prompt() {
            return password;
        }
        password.context(
            "if this machine doesn't have the GPG key, `uz profile NAME` gives it stores of its \
             own, or `password_store: keyring` keeps the passwords in the desktop keyring",
        )
    }

    /// Moves the store's password to `to`, and forgets it where it was.
    pub fn move_password(&self, to: &PasswordStore) -> Result<String> {
        let Some(from) = self.holder()?.cloned() else {
            bail!(
                "no vault password in {}",
                self.passwords.describe(&self.vault_name)
            );
        };
        if from == *to {
            return Ok(format!("already in {}", to.describe(&self.vault_name)));
        }
        let password = self.password()?;
        to.put(&self.vault_name, &password)?;
        match to.get(&self.vault_name)? {
            Some(back) if *back == *password => {}
            _ => bail!(
                "{} didn't give the password back; it is still in {}",
                to.describe(&self.vault_name),
                from.describe(&self.vault_name)
            ),
        }
        from.delete(&self.vault_name)?;
        Ok(format!(
            "moved from {} to {}",
            from.describe(&self.vault_name),
            to.describe(&self.vault_name)
        ))
    }

    /// Where the store's password is kept, or would be: the one it is read
    /// from, then any copies.
    pub fn password_location(&self) -> Result<String> {
        let holders = self.holders()?;
        Ok(match holders.split_first() {
            Some((first, rest)) => {
                let mut text = first.describe(&self.vault_name);
                for copy in rest {
                    text.push_str(&format!("; a copy in {}", copy.describe(&self.vault_name)));
                }
                text
            }
            None => format!("none yet; {}", self.passwords.describe(&self.vault_name)),
        })
    }

    fn decrypt(&self, file: &Path) -> Result<Zeroizing<Vec<u8>>> {
        let password = self.password()?;
        Ok(Zeroizing::new(ansible_vault::decrypt_file(
            file,
            key(&password),
        )?))
    }

    /// Adds the top-level keys of `yaml` (a mapping) to the store, without
    /// an editor, so a secret can be put in with nobody at a terminal: the
    /// text is appended as it is, so the store keeps its comments and
    /// order. A key the store has already is never overwritten; that stays
    /// `edit`'s. Gives back the keys added.
    pub fn add(&self, yaml: &str) -> Result<Vec<String>> {
        self.require()?;
        let plain = self.decrypt(&self.secret_file)?;
        let text = String::from_utf8_lossy(&plain).into_owned();
        let (merged, added) = appended(&text, yaml)?;
        let password = self.password()?;
        ansible_vault::encrypt_file(&self.secret_file, merged.as_bytes(), key(&password))?;
        Ok(added)
    }

    /// The decrypted secrets as JSON, in file order. What the vault has of
    /// the store comes first, and what's only in the file is still found.
    pub fn get(&self) -> Result<serde_json::Value> {
        let there = match self.in_vault() {
            // Not read, so what the file has may do.
            Err(e) if self.secret_file.is_file() => {
                eprintln!("uz: {}: only its file is read: {e:#}", self.label());
                None
            }
            other => other?,
        };
        let Some(serde_json::Value::Object(there)) = there else {
            return self.get_file();
        };
        let mut all = match self.secret_file.is_file() {
            // One that needs the GPG key isn't worth asking for it.
            true if self.holder()?.is_some_and(|h| h.kind() != "gpg") => self.get_file()?,
            _ => serde_json::json!({}),
        };
        for (key, value) in there {
            all[key] = value;
        }
        Ok(all)
    }

    /// What the store's file has.
    pub fn get_file(&self) -> Result<serde_json::Value> {
        self.require()?;
        let plain = self.decrypt(&self.secret_file)?;
        yaml_to_json(&String::from_utf8_lossy(&plain))
    }

    /// Puts `value` at the dotted `path` (`etcd_snapshots.core`), making
    /// the store first if needed; whether anything changed. A new top-level
    /// key is added at the end, keeping the file as it was; changing one
    /// that is there writes the file anew, without its comments.
    pub fn set(&self, path: &str, value: serde_json::Value) -> Result<bool> {
        self.set_because(path, value, None)
    }

    /// [`set`](Self::set), with why it's kept for the item's notes when the
    /// store is in the vault.
    pub fn set_because(
        &self,
        path: &str,
        value: serde_json::Value,
        reason: Option<&str>,
    ) -> Result<bool> {
        let keys: Vec<&str> = path.split('.').filter(|k| !k.is_empty()).collect();
        let Some((top, _)) = keys.split_first() else {
            bail!("no key to set");
        };
        if let Some(name) = &self.shared {
            if self.in_vault()?.as_ref().and_then(|v| field(v, path)) == Some(&value) {
                return Ok(false);
            }
            shared::set(name, path, value, reason)?;
            return Ok(true);
        }
        self.ensure_password()?;
        let plain = if self.secret_file.is_file() {
            self.decrypt(&self.secret_file)?
        } else {
            Zeroizing::new(Vec::new())
        };
        let text = String::from_utf8_lossy(&plain).into_owned();
        let current = if text.trim().is_empty() {
            serde_json::Value::Object(Default::default())
        } else {
            yaml_to_json(&text)?
        };
        if field(&current, path) == Some(&value) {
            return Ok(false);
        }
        let mut nested = value;
        for key in keys.iter().skip(1).rev() {
            nested = serde_json::json!({ *key: nested });
        }
        let updated = if current.get(*top).is_none() {
            let block = serde_yaml::to_string(&serde_json::json!({ *top: nested }))?;
            let sep = if text.is_empty() || text.ends_with('\n') {
                ""
            } else {
                "\n"
            };
            format!("{text}{sep}{block}")
        } else {
            let mut all = current;
            let mut at = &mut all;
            for key in &keys[..keys.len() - 1] {
                if !at.get(*key).is_some_and(|v| v.is_object()) {
                    at[*key] = serde_json::json!({});
                }
                at = &mut at[*key];
            }
            at[keys[keys.len() - 1]] = field(&serde_json::json!({ *top: nested }), path)
                .cloned()
                .unwrap_or_default();
            serde_yaml::to_string(&all)?
        };
        let password = self.password()?;
        ansible_vault::encrypt_file(&self.secret_file, updated.as_bytes(), key(&password))?;
        Ok(true)
    }

    /// Moves the top-level keys `tops` of the store's file to the vault,
    /// `reason` in their notes: each is read back before any leaves the
    /// file, and the file is left to delete when nothing is.
    pub fn to_vault(&self, tops: &[String], reason: &str) -> Result<()> {
        let name = self
            .shared
            .as_deref()
            .context("no vault has the stores: `secrets_vault:` under `uz:` names its context")?;
        let all = self.get_file()?;
        for top in tops {
            let value = all
                .get(top)
                .with_context(|| format!("{} has no '{top}'", self.label()))?;
            shared::put(name, top, value, Some(reason))?;
        }
        self.remove(tops)
    }

    /// Takes the dotted `paths` out of the store's file, which is written
    /// anew without its comments.
    pub fn remove(&self, paths: &[String]) -> Result<()> {
        let mut all = self.get_file()?;
        for path in paths {
            let (parent, key) = path.rsplit_once('.').unwrap_or(("", path));
            parent
                .split('.')
                .filter(|k| !k.is_empty())
                .try_fold(&mut all, |at, k| at.get_mut(k))
                .and_then(|at| at.as_object_mut()?.shift_remove(key))
                .with_context(|| format!("{} has no '{path}'", self.label()))?;
        }
        let password = self.password()?;
        let text = Zeroizing::new(serde_yaml::to_string(&all)?);
        ansible_vault::encrypt_file(&self.secret_file, text.as_bytes(), key(&password))?;
        Ok(())
    }

    /// Opens the secrets in `$EDITOR`, creating the store first if needed.
    pub fn edit(&self) -> Result<()> {
        self.ensure_password()?;
        self.open_in_editor()
    }

    /// Creates whatever of the password and the secret file is missing.
    pub fn ensure(&self) -> Result<()> {
        self.ensure_password()?;
        if !self.secret_file.is_file() {
            self.open_in_editor()?;
        }
        Ok(())
    }

    /// `ansible-vault edit`, or `create` when there is no secret file yet:
    /// the plaintext goes to a private temporary file - in memory where
    /// /dev/shm exists - for `$EDITOR`, and is encrypted back if it changed.
    fn open_in_editor(&self) -> Result<()> {
        let existing = self.secret_file.is_file();
        let plain = if existing {
            self.decrypt(&self.secret_file)?
        } else {
            Zeroizing::new(Vec::new())
        };

        let mut builder = tempfile::Builder::new();
        builder.prefix("uz-secret-").suffix(".yaml");
        let shm = Path::new("/dev/shm");
        let mut tmp = if shm.is_dir() {
            builder.tempfile_in(shm)
        } else {
            builder.tempfile()
        }
        .context("creating a temporary file for the editor")?;
        tmp.write_all(&plain)
            .and_then(|_| tmp.flush())
            .context("writing the temporary file")?;

        let editor = std::env::var("EDITOR")
            .ok()
            .filter(|e| !e.trim().is_empty())
            .unwrap_or_else(|| "vi".to_string());
        // Through sh, so an EDITOR with arguments (`code -w`) works.
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "$UZ_EDITOR \"$1\"", "sh"])
            .arg(tmp.path())
            .env("UZ_EDITOR", &editor);
        status(&mut cmd, &editor)?;

        let edited =
            Zeroizing::new(fs::read(tmp.path()).context("reading back the temporary file")?);
        drop(tmp);
        if existing && *edited == *plain {
            return Ok(());
        }
        let password = self.password()?;
        ansible_vault::encrypt_file(&self.secret_file, &edited, key(&password))?;
        Ok(())
    }

    /// Makes a password when no store has one. It goes in the configured
    /// store, and a copy in the keyring when there is one, so the new store
    /// opens without the GPG key too.
    fn ensure_password(&self) -> Result<()> {
        if self.holder()?.is_none() {
            let password = new_password()?;
            self.passwords.put(&self.vault_name, &password)?;
            if !cfg!(test) && self.passwords != KEYRING && KEYRING.has(&self.vault_name).is_ok() {
                let _ = KEYRING.put(&self.vault_name, &password);
            }
        }
        Ok(())
    }

    /// Re-encrypts the secrets under a new random password and replaces the
    /// stored one.
    ///
    /// The secret file is first moved to `<file>.bak`, which is only removed
    /// once the new password is in place, so an interrupted rotation can be
    /// run again and picks up from the backup.
    pub fn rotate(&self) -> Result<()> {
        let mut bak = self.secret_file.clone().into_os_string();
        bak.push(".bak");
        let bak = PathBuf::from(bak);
        if !bak.is_file() {
            fs::rename(&self.secret_file, &bak)
                .with_context(|| format!("moving {} aside", self.secret_file.display()))?;
        }

        // The new password goes wherever the old one is, copies too.
        let mut holders: Vec<PasswordStore> = self.holders()?.into_iter().cloned().collect();
        if holders.is_empty() {
            holders.push(self.passwords.clone());
        }
        let new_name = format!("{}_new", self.vault_name);
        let new = new_password()?;
        for holder in &holders {
            holder.put(&new_name, &new)?;
        }

        let plain = self.decrypt(&bak)?;
        ansible_vault::encrypt_file(&self.secret_file, &plain, key(&new))?;

        for holder in &holders {
            holder.put(&self.vault_name, &new)?;
            holder.delete(&new_name)?;
        }
        fs::remove_file(&bak).with_context(|| format!("removing {}", bak.display()))
    }
}

/// The gpg password store of `profile`'s stores in `dir`.
fn gpg_store(profile: &Profile, dir: &Path) -> PasswordStore {
    PasswordStore::Gpg {
        dir: dir.to_path_buf(),
        key: profile.gpg_key.clone(),
    }
}

/// 64 random letters and digits and a newline, as the vault passwords have
/// always been.
fn new_password() -> Result<Zeroizing<Vec<u8>>> {
    let charset = Charset {
        letters: true,
        digits: true,
        symbols: false,
    };
    let mut password = password::generate(64, charset)?;
    password.push('\n');
    Ok(Zeroizing::new(password.into_bytes()))
}

/// The vault key a stored password stands for: like ansible-vault reading
/// a password file, without the trailing newline.
fn key(password: &[u8]) -> &[u8] {
    password.trim_ascii()
}

pub(crate) fn status(cmd: &mut Command, what: &str) -> Result<()> {
    let status = cmd.status().with_context(|| format!("running {what}"))?;
    if !status.success() {
        bail!("{what} failed ({status})");
    }
    Ok(())
}

fn output(cmd: &mut Command, what: &str) -> Result<Vec<u8>> {
    let out = cmd
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| format!("running {what}"))?;
    if !out.status.success() {
        bail!("{what} failed ({})", out.status);
    }
    Ok(out.stdout)
}

fn feed(cmd: &mut Command, input: &[u8], what: &str) -> Result<()> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {what}"))?;
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(input)
        .with_context(|| format!("writing to {what}"))?;
    let status = child.wait()?;
    if !status.success() {
        bail!("{what} failed ({status})");
    }
    Ok(())
}

/// Converts the decrypted YAML to JSON, resolving `<<` merge keys.
pub fn yaml_to_json(yaml: &str) -> Result<serde_json::Value> {
    let mut value: serde_yaml::Value = serde_yaml::from_str(yaml).context("parsing the secrets")?;
    value.apply_merge().context("resolving merge keys")?;
    serde_json::to_value(value).context("converting the secrets to JSON")
}

/// `store` (the secrets' YAML) with the top-level keys of `yaml` appended,
/// and those keys; an error when `yaml` isn't a mapping, is empty, or has
/// a key `store` has already.
pub fn appended(store: &str, yaml: &str) -> Result<(String, Vec<String>)> {
    let have = yaml_to_json(if store.trim().is_empty() { "{}" } else { store })?;
    let new: serde_yaml::Value = serde_yaml::from_str(yaml).context("parsing what to add")?;
    let Some(new) = new.as_mapping().filter(|m| !m.is_empty()) else {
        bail!("give a YAML mapping to add, e.g. `namecheap: {{key: ...}}`");
    };
    let mut added = Vec::new();
    for k in new.keys() {
        let k = k
            .as_str()
            .with_context(|| format!("a key to add isn't text: {k:?}"))?;
        if have.get(k).is_some() {
            bail!("the store has '{k}' already; `uz secret edit` changes it");
        }
        added.push(k.to_string());
    }
    let mut merged = store.to_string();
    if !merged.is_empty() && !merged.ends_with('\n') {
        merged.push('\n');
    }
    merged.push_str(yaml.trim_end());
    merged.push('\n');
    yaml_to_json(&merged).context("the store with it added")?;
    Ok((merged, added))
}

/// The value at a dotted path such as `hetzner.prod`, like jq's `.hetzner.prod`.
pub fn field<'a>(value: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    path.trim_start_matches('.')
        .split('.')
        .filter(|key| !key.is_empty())
        .try_fold(value, |value, key| match value {
            serde_json::Value::Array(items) => items.get(key.parse::<usize>().ok()?),
            _ => value.get(key),
        })
}

/// A value as `jq -r` prints it: strings bare, everything else as JSON.
pub fn raw(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn adding_appends_new_keys_and_never_overwrites() {
        let store = "# my secrets\nhetzner:\n  prod: abc";
        let (merged, added) = appended(store, "namecheap:\n  user: u\n  key: k\n").unwrap();
        assert_eq!(added, ["namecheap"]);
        assert!(merged.starts_with("# my secrets\nhetzner:\n  prod: abc\nnamecheap:\n"));
        let v = yaml_to_json(&merged).unwrap();
        assert_eq!(field(&v, "namecheap.key"), Some(&json!("k")));
        assert_eq!(field(&v, "hetzner.prod"), Some(&json!("abc")));
        assert!(appended(store, "hetzner:\n  dev: x\n").is_err());
        assert!(appended(store, "just text").is_err());
        assert!(appended("", "a: 1").unwrap().0 == "a: 1\n");
    }

    #[test]
    fn names_the_default_and_named_stores() {
        let d = Store::new(Path::new("/s"), "");
        assert_eq!(d.secret_file, PathBuf::from("/s/secrets.yaml"));
        assert_eq!(d.vault_name, "vault");
        assert_eq!(d.gpg.describe("vault"), "/s/vault.asc");
        let n = Store::new(Path::new("/s"), "evgnomon_uzcode");
        assert_eq!(n.secret_file, PathBuf::from("/s/evgnomon_uzcode.yaml"));
        assert_eq!(n.vault_name, "evgnomon_uzcode.vault");
        assert_eq!(d.label(), "the default store");
        assert_eq!(n.label(), "store 'evgnomon_uzcode'");

        let profile = Profile {
            name: Some("wsl".into()),
            gpg_key: Some("ABCD".into()),
        };
        let gpg = gpg_store(&profile, Path::new("/s"));
        let m = Store::on(&profile, Path::new("/s"), "", gpg.clone());
        assert_eq!(m.secret_file, PathBuf::from("/s/wsl/secrets.yaml"));
        assert_eq!(m.vault_name, "wsl/vault");
        assert_eq!(m.label(), "the default store of wsl");
        assert_eq!(m.gpg.describe(&m.vault_name), "/s/wsl/vault.asc");
        assert_eq!(
            m.gpg,
            PasswordStore::Gpg {
                dir: "/s".into(),
                key: Some("ABCD".into())
            }
        );
        let shared = Profile {
            name: None,
            gpg_key: Some("C412".into()),
        };
        let s = Store::on(&shared, Path::new("/s"), "", PasswordStore::Keyring);
        assert_eq!(s.vault_name, "vault");
        assert_eq!(s.passwords, PasswordStore::Keyring);
    }

    #[test]
    fn a_password_is_found_where_it_is_and_moved_between_stores() {
        let dir = tempfile::tempdir().unwrap();
        let at = |n: &str| dir.path().join(n).display().to_string();
        let a = PasswordStore::Command {
            get: format!("cat {} 2>/dev/null || true", at("a-{name}")),
            save: Some(format!("cat > {}", at("a-{name}"))),
        };
        let b = PasswordStore::Command {
            get: format!("cat {} 2>/dev/null || true", at("b-{name}")),
            save: Some(format!("cat > {}", at("b-{name}"))),
        };
        let store = Store::on(&Profile::default(), dir.path(), "x", a.clone());
        assert!(store.holder().unwrap().is_none());
        store.ensure_password().unwrap();
        assert_eq!(store.holder().unwrap(), Some(&a));
        let before = store.password().unwrap();

        // The command store can't forget, so the copy in `a` stays; `b`
        // has it too, the same.
        store.move_password(&b).unwrap();
        assert_eq!(&**b.get("x.vault").unwrap().unwrap(), &**before);
    }

    #[test]
    fn a_field_is_set_keeping_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join("pw").display().to_string();
        let pw = PasswordStore::Command {
            get: format!("cat {at} 2>/dev/null || true"),
            save: Some(format!("cat > {at}")),
        };
        let store = Store::on(&Profile::default(), dir.path(), "x", pw);
        let keys = json!({"access_key": "a", "secret_key": "s"});
        assert!(store.set("etcd_snapshots.core", keys.clone()).unwrap());
        assert!(!store.set("etcd_snapshots.core", keys.clone()).unwrap());
        assert_eq!(
            field(&store.get().unwrap(), "etcd_snapshots.core"),
            Some(&keys)
        );

        // A new top-level key leaves what's there as it was, comments too.
        let plain = "# mine\nhetzner:\n  prod: tok\n";
        let password = store.password().unwrap();
        ansible_vault::encrypt_file(&store.secret_file, plain.as_bytes(), key(&password)).unwrap();
        store.set("etcd_snapshots.core", keys.clone()).unwrap();
        let text = String::from_utf8(store.decrypt(&store.secret_file).unwrap().to_vec()).unwrap();
        assert!(text.starts_with(plain), "{text}");
        // And one there is changed, the rest kept.
        store
            .set("etcd_snapshots.t4.access_key", json!("b"))
            .unwrap();
        let all = store.get().unwrap();
        assert_eq!(raw(field(&all, "hetzner.prod").unwrap()), "tok");
        assert_eq!(field(&all, "etcd_snapshots.core"), Some(&keys));
        assert_eq!(
            raw(field(&all, "etcd_snapshots.t4.access_key").unwrap()),
            "b"
        );
        // What's removed goes, at any depth, and nothing else does.
        let gone = ["hetzner".to_string(), "etcd_snapshots.t4".to_string()];
        store.remove(&gone).unwrap();
        assert_eq!(
            store.get().unwrap(),
            json!({"etcd_snapshots": {"core": keys}})
        );
        assert!(store.remove(&gone[..1]).is_err());
    }

    #[test]
    fn converts_yaml_keeping_order_and_merges() {
        let json =
            yaml_to_json("b: 1\na:\n  x: \"s\"\nbase: &b {k: v}\nc:\n  <<: *b\n  z: 2\n").unwrap();
        assert_eq!(
            json.to_string(),
            r#"{"b":1,"a":{"x":"s"},"base":{"k":"v"},"c":{"z":2,"k":"v"}}"#
        );
    }

    #[test]
    fn picks_fields_like_jq() {
        let v = json!({"hetzner": {"prod": "tok"}, "list": [1, {"a": true}], "n": 3});
        assert_eq!(raw(field(&v, ".hetzner.prod").unwrap()), "tok");
        assert_eq!(raw(field(&v, "list.1.a").unwrap()), "true");
        assert_eq!(raw(field(&v, "n").unwrap()), "3");
        assert_eq!(field(&v, "hetzner.dev"), None);
        assert_eq!(field(&v, ".").unwrap(), &v);
    }

    #[test]
    fn new_passwords_look_like_the_old_ones() {
        let p = new_password().unwrap();
        assert_eq!(p.len(), 65);
        assert_eq!(p[64], b'\n');
        assert!(p[..64].iter().all(u8::is_ascii_alphanumeric));
    }
}
