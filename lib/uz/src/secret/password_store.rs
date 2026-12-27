// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Where a secret store's vault password is kept.
//!
//! - `gpg`, the default: `<name>.asc` next to the stores, armored and
//!   encrypted to the config's `gpg.key` (on a YubiKey, it asks for the key
//!   and its PIN every time).
//! - `keyring`: the desktop's keyring through the Secret Service API (GNOME
//!   Keyring, KWallet), unlocked when you log in; no prompts after that.
//! - `command`: any program that prints the password, e.g.
//!   `pass show uzcode/{name}` or `op read op://vault/{name}/password`,
//!   with `password_save_command` to keep new ones (fed the password on
//!   stdin, e.g. `pass insert -m uzcode/{name}`).
//!
//! Which one is used is a flag, `--password-store`, `UZ_PASSWORD_STORE`, or
//! `password_store:` under `uz:` in the config (and so in a profile). A
//! password already in `<name>.asc` is still found when another store is
//! configured, so stores can move over one at a time (`uz secret move`).
//!
//! Nothing here waits on a prompt nobody will answer: without a terminal
//! (an agent's command, a cron job) gpg runs with `--pinentry-mode error`
//! and a locked keyring isn't unlocked, so a password only gpg has fails at
//! once, naming it, instead of a YubiKey PIN dialog waiting for the night.
//! `--pinentry` (`UZ_PINENTRY=1`, `pinentry: true`) lets them ask anyway,
//! as `uz secret keyring sync` does.

use super::{feed, output};
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

/// Set by commands that are only run with the user there.
static PROMPT: AtomicBool = AtomicBool::new(false);

/// Lets gpg and the keyring ask (a PIN, an unlock) for the rest of the run,
/// terminal or not: for a command the user runs themselves, like `uz secret
/// keyring sync`, whose desktop pinentry needs no terminal.
pub fn allow_prompts() {
    PROMPT.store(true, Ordering::Relaxed);
}

/// Whether gpg may start pinentry and the keyring an unlock dialog:
/// allowed, `--pinentry`, or someone at a terminal.
pub fn may_prompt() -> bool {
    PROMPT.load(Ordering::Relaxed)
        || crate::flag::on(&[], "--pinentry")
        || std::io::stdin().is_terminal()
        || std::io::stderr().is_terminal()
}

/// `gpg --decrypt asc` that never starts pinentry: a key that needs a PIN
/// or passphrase is an error saying so, at once.
fn decrypt_quietly(asc: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let out = Command::new("gpg")
        .args([
            "--batch",
            "--quiet",
            "--pinentry-mode",
            "error",
            "--decrypt",
        ])
        .arg(asc)
        .stdin(Stdio::null())
        .output()
        .context("running gpg --decrypt")?;
    if out.status.success() {
        return Ok(Zeroizing::new(out.stdout));
    }
    let why = String::from_utf8_lossy(&out.stderr);
    let why = why.lines().last().unwrap_or("").trim();
    bail!(
        "{} needs the GPG key (YubiKey PIN), and nothing can ask for it here, without a \
         terminal ({why}); `uz secret keyring sync` copies it into the keyring once, while \
         you're there",
        asc.display()
    )
}

/// The application attribute every keyring item of ours carries.
const KEYRING_APP: &str = "uzcode";

/// One place vault passwords are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordStore {
    /// `<name>.asc` in `dir`, encrypted to `key` (gpg's default key when
    /// unset).
    Gpg { dir: PathBuf, key: Option<String> },
    /// The desktop keyring.
    Keyring,
    /// `get` prints the password; `save`, if given, keeps one from stdin.
    /// `{name}` in either is the password's name.
    Command { get: String, save: Option<String> },
}

impl PasswordStore {
    /// The store the flags and the config ask for, with gpg's files in
    /// `dir` encrypted to `key`.
    pub fn configured(dir: &Path, key: Option<String>) -> Result<PasswordStore> {
        let kind = crate::flag::value(None, "--password-store").unwrap_or_else(|| "gpg".into());
        PasswordStore::named(&kind, dir, key)
    }

    /// The store called `kind`: `gpg`, `keyring` or `command`.
    pub fn named(kind: &str, dir: &Path, key: Option<String>) -> Result<PasswordStore> {
        Ok(match kind.trim() {
            "gpg" => PasswordStore::Gpg {
                dir: dir.to_path_buf(),
                key,
            },
            "keyring" => PasswordStore::Keyring,
            "command" => {
                let Some(get) = crate::flag::value(None, "--password-command") else {
                    bail!(
                        "password store 'command' needs the command that prints a password: \
                         UZ_PASSWORD_COMMAND or `password_command:` under `uz:` in config.yaml, \
                         e.g. 'pass show uzcode/{{name}}'"
                    );
                };
                PasswordStore::Command {
                    get,
                    save: crate::flag::value(None, "--password-save-command"),
                }
            }
            other => bail!("unknown password store '{other}': want gpg, keyring or command"),
        })
    }

    /// What it is called in the settings.
    pub fn kind(&self) -> &'static str {
        match self {
            PasswordStore::Gpg { .. } => "gpg",
            PasswordStore::Keyring => "keyring",
            PasswordStore::Command { .. } => "command",
        }
    }

    /// The password called `name`, or `None` when this store has none.
    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match self {
            PasswordStore::Gpg { dir, .. } => {
                let asc = asc(dir, name);
                if !asc.is_file() {
                    return Ok(None);
                }
                if !may_prompt() {
                    return decrypt_quietly(&asc).map(Some);
                }
                let mut cmd = Command::new("gpg");
                cmd.args(["--quiet", "--decrypt"]).arg(&asc);
                output(&mut cmd, "gpg --decrypt").map(|p| Some(Zeroizing::new(p)))
            }
            PasswordStore::Keyring => keyring::get(name),
            PasswordStore::Command { get, .. } => {
                let mut cmd = shell(get, name);
                let password = Zeroizing::new(output(&mut cmd, "the password command")?);
                Ok((!password.trim_ascii().is_empty()).then_some(password))
            }
        }
    }

    /// Whether this store has a password called `name`, without asking for
    /// it where that can be told apart.
    pub fn has(&self, name: &str) -> Result<bool> {
        match self {
            PasswordStore::Gpg { dir, .. } => Ok(asc(dir, name).is_file()),
            PasswordStore::Keyring => keyring::has(name),
            PasswordStore::Command { .. } => Ok(self.get(name)?.is_some()),
        }
    }

    /// Keep `password` as `name`, replacing what was there.
    pub fn put(&self, name: &str, password: &[u8]) -> Result<()> {
        match self {
            PasswordStore::Gpg { dir, key } => {
                let asc = asc(dir, name);
                if let Some(parent) = asc.parent() {
                    fs::create_dir_all(parent)
                        .with_context(|| format!("creating {}", parent.display()))?;
                }
                let mut cmd = Command::new("gpg");
                cmd.args(["--yes", "--armor", "--encrypt"]);
                match key {
                    Some(key) => cmd.args(["--recipient", key]),
                    None => cmd.arg("--default-recipient-self"),
                };
                cmd.arg("--output").arg(&asc);
                feed(&mut cmd, password, "gpg --encrypt")
            }
            PasswordStore::Keyring => keyring::put(name, password),
            PasswordStore::Command { save, .. } => {
                let Some(save) = save else {
                    bail!(
                        "the password store 'command' can't keep a new password without \
                         `password_save_command` (UZ_PASSWORD_SAVE_COMMAND), e.g. \
                         'pass insert -m uzcode/{{name}}'; or put it in your tool as '{name}' \
                         yourself"
                    );
                };
                feed(
                    &mut shell(save, name),
                    password,
                    "the password save command",
                )
            }
        }
    }

    /// Forget the password called `name`. Not there is not an error.
    pub fn delete(&self, name: &str) -> Result<()> {
        match self {
            PasswordStore::Gpg { dir, .. } => {
                let asc = asc(dir, name);
                match fs::remove_file(&asc) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        Err(e).with_context(|| format!("removing {}", asc.display()))
                    }
                    _ => Ok(()),
                }
            }
            PasswordStore::Keyring => keyring::delete(name),
            PasswordStore::Command { .. } => {
                eprintln!("uz secret: remove '{name}' from your password tool yourself");
                Ok(())
            }
        }
    }

    /// Where `name` is kept, for messages.
    pub fn describe(&self, name: &str) -> String {
        match self {
            PasswordStore::Gpg { dir, .. } => asc(dir, name).display().to_string(),
            PasswordStore::Keyring => format!("the keyring, as '{}'", keyring::label(name)),
            PasswordStore::Command { .. } => format!("your password tool, as '{name}'"),
        }
    }
}

fn asc(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.asc"))
}

/// `template` run by `sh`, `{name}` replaced and `UZ_SECRET_NAME` set to it.
fn shell(template: &str, name: &str) -> Command {
    let mut cmd = Command::new("sh");
    cmd.args(["-c", &template.replace("{name}", name)])
        .env("UZ_SECRET_NAME", name);
    cmd
}

/// The Secret Service side: one item per password in the default
/// collection, found by its attributes.
mod keyring {
    use super::*;
    use secret_service::EncryptionType;
    use secret_service::blocking::SecretService;

    pub(super) fn label(name: &str) -> String {
        format!("uzcode vault password {name}")
    }

    fn attributes(name: &str) -> HashMap<&str, &str> {
        HashMap::from([("application", KEYRING_APP), ("vault", name)])
    }

    fn connect() -> Result<SecretService<'static>> {
        SecretService::connect(EncryptionType::Dh).context(
            "no keyring here: the Secret Service (GNOME Keyring, KWallet) isn't running on \
             this machine's session bus - use --password-store gpg or command",
        )
    }

    pub(super) fn has(name: &str) -> Result<bool> {
        let ss = connect()?;
        let found = ss
            .search_items(attributes(name))
            .context("searching the keyring")?;
        Ok(!found.unlocked.is_empty() || !found.locked.is_empty())
    }

    pub(super) fn get(name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let ss = connect()?;
        let found = ss
            .search_items(attributes(name))
            .context("searching the keyring")?;
        let item = match (found.unlocked.first(), found.locked.first()) {
            (Some(item), _) => item,
            (None, Some(item)) => {
                if !may_prompt() {
                    bail!(
                        "'{}' is in the keyring, but the keyring is locked, and nothing can \
                         unlock it here, without a terminal; it unlocks when you log in to \
                         the desktop",
                        label(name)
                    );
                }
                item.unlock().context("unlocking the keyring")?;
                item
            }
            (None, None) => return Ok(None),
        };
        let secret = item.get_secret().context("reading from the keyring")?;
        Ok(Some(Zeroizing::new(secret)))
    }

    pub(super) fn put(name: &str, password: &[u8]) -> Result<()> {
        let ss = connect()?;
        let collection = ss
            .get_default_collection()
            .context("opening the keyring's default collection")?;
        if collection.is_locked().unwrap_or(false) {
            if !may_prompt() {
                bail!(
                    "the keyring is locked, and nothing can unlock it here, without a \
                     terminal; it unlocks when you log in to the desktop"
                );
            }
            collection.unlock().context("unlocking the keyring")?;
        }
        collection
            .create_item(&label(name), attributes(name), password, true, "text/plain")
            .context("saving to the keyring")?;
        Ok(())
    }

    pub(super) fn delete(name: &str) -> Result<()> {
        let ss = connect()?;
        let found = ss
            .search_items(attributes(name))
            .context("searching the keyring")?;
        for item in found.unlocked.iter().chain(found.locked.iter()) {
            item.delete().context("removing from the keyring")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_are_named_by_kind() {
        let dir = Path::new("/tmp/secrets");
        let gpg = PasswordStore::named("gpg", dir, Some("K".into())).unwrap();
        assert_eq!(gpg.kind(), "gpg");
        assert_eq!(
            gpg.describe("uzcode.vault"),
            "/tmp/secrets/uzcode.vault.asc"
        );
        assert_eq!(
            PasswordStore::named("keyring", dir, None).unwrap(),
            PasswordStore::Keyring
        );
        assert!(PasswordStore::named("vault", dir, None).is_err());
    }

    #[test]
    fn a_command_store_prints_and_keeps_through_the_shell() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("{name}");
        let store = PasswordStore::Command {
            get: format!("cat {} 2>/dev/null || true", file.display()),
            save: Some(format!("cat > {}", file.display())),
        };
        assert!(store.get("a.vault").unwrap().is_none());
        store.put("a.vault", b"s3cret\n").unwrap();
        assert_eq!(&**store.get("a.vault").unwrap().unwrap(), b"s3cret\n");
        assert!(store.has("a.vault").unwrap());

        let read_only = PasswordStore::Command {
            get: "true".into(),
            save: None,
        };
        assert!(read_only.put("a.vault", b"x").is_err());
    }
}
