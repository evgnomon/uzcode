// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The ansible-vault encrypted secrets file.

use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use ansible_vault::password;

use crate::error::{Context, Result};
use crate::inventory::Inventory;

/// The single mapping, host name -> WireGuard private key, that the
/// vault file holds. Keeping every host in one file (rather than one
/// vaulted file per host) is what lets `uz daemon install` resolve any
/// host's key by name.
pub const PRIVATE_KEYS_VAR: &str = "uzcode_private_keys";

/// Beside them, host name -> its SSH host keys, file name under /etc/ssh
/// (`ssh_host_ed25519_key`, `ssh_host_ed25519_key.pub`, ...) -> content:
/// the bastion's, so a replacement comes up with the keys your machines
/// know (ADR-0002, #111). `uz bastion save` takes them in.
pub const SSH_HOST_KEYS_VAR: &str = "uzcode_ssh_host_keys";

/// A host's SSH host keys: file name under /etc/ssh -> content.
pub type HostKeys = BTreeMap<String, String>;

/// What the vault file holds.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Secrets {
    #[serde(rename = "uzcode_private_keys", default)]
    private_keys: BTreeMap<String, String>,
    #[serde(
        rename = "uzcode_ssh_host_keys",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    ssh_host_keys: BTreeMap<String, HostKeys>,
}

/// The uz secret store holding the inventory vault's password, and its key
/// there: `uz secret get uzcode` prints `{"vault": "..."}`.
const PASSWORD_STORE: &str = "uzcode";
const PASSWORD_KEY: &str = "vault";

/// The uz secret store the file's content is in instead, when it's in the
/// password vault (`secrets_vault`, uzcode/uzcode#267).
const MESH_STORE: &str = "mesh";

/// `uz secret` next to this executable, or on PATH.
fn uz_secret() -> std::process::Command {
    let program = "uz-secret";
    let beside = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join(program)))
        .filter(|p| p.is_file());
    match beside {
        Some(path) => std::process::Command::new(path),
        None => std::process::Command::new(program),
    }
}

/// What [`MESH_STORE`] has, `None` when there is no such store. One that is
/// there and can't be read is an error: taken for empty, the keys in it
/// would be made anew.
fn from_vault() -> Result<Option<Secrets>> {
    use std::process::Stdio;
    // The tests leave the desktop's keyring, and the vault, alone.
    if cfg!(test) {
        return Ok(None);
    }
    let out = match uz_secret()
        .args(["get", MESH_STORE])
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => bail!("run uz-secret: {e}"),
    };
    let said = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        let secrets = serde_json::from_slice(&out.stdout).ctx("read the mesh's keys")?;
        return Ok(Some(secrets));
    }
    if said.contains("secret file not found") || said.contains("no vault password for") {
        return Ok(None);
    }
    bail!("the mesh's keys can't be read: {}", said.trim());
}

/// Puts one key of [`MESH_STORE`], a mapping, in place of what it has.
fn to_vault(key: &str, value: &impl serde::Serialize) -> Result<()> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = uz_secret()
        .args(["set", MESH_STORE, "--field", key])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .ctx("run uz-secret")?;
    let text = serde_json::to_vec(value).ctx("encode secrets")?;
    // Closed when it's dropped, which is how uz-secret knows it's all.
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&text).ctx("write to uz-secret")?;
    }
    if !child.wait().ctx("run uz-secret")?.success() {
        bail!("{key} couldn't be put in the vault");
    }
    Ok(())
}

/// The vault password from [`PASSWORD_STORE`], through `uz secret get`,
/// which reads the keyring first, so it opens with nobody at the terminal.
/// `None` when it can't be had that way.
fn from_store() -> Option<String> {
    use std::process::Stdio;
    let out = uz_secret()
        .args(["get", PASSWORD_STORE])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let secrets: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    secrets[PASSWORD_KEY]
        .as_str()
        .map(str::trim)
        .filter(|pw| !pw.is_empty())
        .map(str::to_string)
}

/// uz net mesh reads and writes the ansible-vault format itself, so
/// ansible doesn't have to be installed, but the file is still exactly
/// what `ansible-vault edit` expects, and the password comes from
/// wherever ansible would find it (--vault-password-file,
/// ANSIBLE_VAULT_PASSWORD_FILE, vault_password_file in ansible.cfg), else
/// from the uz secret store `uzcode` (its `vault`), else a prompt.
#[derive(Debug, Default)]
pub struct Vault {
    /// The secrets file, encrypted in place.
    pub path: PathBuf,
    /// The directory whose ansible.cfg (with e.g. vault_password_file)
    /// applies, as if ansible-vault were run there.
    pub dir: PathBuf,
    /// When set, used in place of any configured password file.
    pub password_file: String,
    password: Password,
}

/// The vault password, resolved at most once per run so a put (decrypt,
/// then encrypt) asks for it once. Never printed.
#[derive(Default)]
struct Password(OnceCell<String>);

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(..)")
    }
}

impl Vault {
    /// The vault for `inv`'s secrets file.
    pub fn new(inv: &Inventory, password_file: &str) -> Vault {
        Vault {
            path: inv.secrets_path(),
            dir: inv.root.clone(),
            password_file: password_file.to_string(),
            ..Vault::default()
        }
    }

    /// Store one host's private key, leaving every other host's alone.
    /// If the file doesn't exist yet it is created and encrypted.
    pub fn put(&self, host: &str, private_key: &str) -> Result<()> {
        let mut secrets = self.load()?;
        if secrets.private_keys.contains_key(host) {
            bail!(
                "{host} already has a private key in {}",
                self.path.display()
            );
        }
        secrets
            .private_keys
            .insert(host.to_string(), private_key.to_string());
        self.save(&secrets)
    }

    /// Store one host's private key, replacing the one it has: what a
    /// host has now, taken back (`uz bastion save`). Says whether it
    /// changed.
    pub fn replace(&self, host: &str, private_key: &str) -> Result<bool> {
        let mut secrets = self.load()?;
        if secrets.private_keys.get(host).map(String::as_str) == Some(private_key) {
            return Ok(false);
        }
        secrets
            .private_keys
            .insert(host.to_string(), private_key.to_string());
        self.save(&secrets)?;
        Ok(true)
    }

    /// Every host's private key, by host name. Decrypting needs the
    /// vault password, but only once there is a secrets file at all.
    pub fn private_keys(&self) -> Result<BTreeMap<String, String>> {
        Ok(self.load()?.private_keys)
    }

    /// A host's SSH host keys; empty when the vault has none for it.
    pub fn ssh_host_keys(&self, host: &str) -> Result<HostKeys> {
        Ok(self
            .load()?
            .ssh_host_keys
            .get(host)
            .cloned()
            .unwrap_or_default())
    }

    /// Store a host's SSH host keys in place of the ones it had. Says
    /// whether they changed.
    pub fn put_ssh_host_keys(&self, host: &str, keys: &HostKeys) -> Result<bool> {
        let mut secrets = self.load()?;
        if secrets.ssh_host_keys.get(host) == Some(keys) {
            return Ok(false);
        }
        secrets.ssh_host_keys.insert(host.to_string(), keys.clone());
        self.save(&secrets)?;
        Ok(true)
    }

    /// Decrypt the secrets file; without one, what the vault has, or nothing.
    fn load(&self) -> Result<Secrets> {
        let raw = match fs::read(&self.path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(from_vault()?.unwrap_or_default());
            }
            Err(e) => bail!("read {}: {e}", self.path.display()),
        };

        // A file that isn't encrypted yet is still readable - it gets
        // encrypted on the way back out, so a hand-created plaintext
        // secrets file converges to a vaulted one rather than erroring.
        let plaintext = if ansible_vault::is_encrypted(&raw) {
            let text = String::from_utf8_lossy(&raw);
            let plain = ansible_vault::decrypt(&text, self.password(false)?.as_bytes())
                .with_ctx(|| format!("decrypt {}", self.path.display()))?;
            String::from_utf8_lossy(&plain).into_owned()
        } else {
            String::from_utf8_lossy(&raw).into_owned()
        };

        if plaintext.trim().is_empty() {
            return Ok(Secrets::default());
        }
        serde_yaml::from_str(&plaintext).with_ctx(|| format!("parse {}", self.path.display()))
    }

    /// Write `secrets` back, encrypted. The plaintext never touches the
    /// disk, and the file is replaced in one rename.
    fn save(&self, secrets: &Secrets) -> Result<()> {
        // No file, and the vault has them: they go back there.
        if !self.path.exists()
            && let Some(there) = from_vault()?
        {
            if there.private_keys != secrets.private_keys {
                to_vault(PRIVATE_KEYS_VAR, &secrets.private_keys)?;
            }
            if there.ssh_host_keys != secrets.ssh_host_keys {
                to_vault(SSH_HOST_KEYS_VAR, &secrets.ssh_host_keys)?;
            }
            return Ok(());
        }
        let body = serde_yaml::to_string(secrets).ctx("encode secrets")?;

        let names: Vec<&str> = secrets.private_keys.keys().map(String::as_str).collect();
        let mut header = format!(
            "---\n\
             # ansible-vault encrypted: every mesh host's WireGuard private key, keyed\n\
             # by inventory hostname ({PRIVATE_KEYS_VAR}), so a play can resolve the key for\n\
             # the host it is running against. Currently: {}.\n",
            names.join(", "),
        );
        if !secrets.ssh_host_keys.is_empty() {
            let hosts: Vec<&str> = secrets.ssh_host_keys.keys().map(String::as_str).collect();
            header.push_str(&format!(
                "# And the SSH host keys of {} ({SSH_HOST_KEYS_VAR}), so a replaced\n\
                 # bastion comes up with the keys your machines know.\n",
                hosts.join(", ")
            ));
        }
        header.push_str(&format!(
            "#\n# Edit with: ansible-vault edit {}\n",
            base_name(&self.path)
        ));

        let new = !fs::read(&self.path).is_ok_and(|raw| ansible_vault::is_encrypted(&raw));
        let password = self.password(new)?;
        ansible_vault::encrypt_file(&self.path, (header + &body).as_bytes(), password.as_bytes())
            .ctx("save the vault")
    }

    /// The vault password. `new` is for encrypting a file that has no
    /// password yet: a prompt then asks twice.
    fn password(&self, new: bool) -> Result<&str> {
        if let Some(pw) = self.password.0.get() {
            return Ok(pw);
        }
        let dir = if self.dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            &self.dir
        };
        // deploy/vault-pass.sh hands out a placeholder while there is no
        // secrets file; this makes it produce the real password.
        let env = [("UZCODE_VAULT_WRITE", "1")];
        let pw = if self.password_file.is_empty() {
            match password::configured_file(dir) {
                Some(_) => password::resolve(dir, &env, new),
                // Nothing configured: the uz secret store, which opens
                // from the keyring with nobody there, then a prompt.
                None => match from_store() {
                    Some(pw) => Ok(pw),
                    None => password::resolve(dir, &env, new),
                },
            }
        } else {
            password::read_file(Path::new(&self.password_file), dir, &env)
        }
        .ctx("vault password")?;
        Ok(self.password.0.get_or_init(|| pw))
    }
}

fn base_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    // A put writes a file `load` reads back with the same password, and
    // the password is asked for once.
    #[test]
    fn put_round_trips_through_a_password_file() {
        let tmp = tempfile::tempdir().unwrap();
        let pw = tmp.path().join("pw");
        fs::write(&pw, "s3cret\n").unwrap();
        let vault = Vault {
            path: tmp.path().join("secrets.yml"),
            password_file: pw.to_string_lossy().into_owned(),
            ..Vault::default()
        };

        vault.put("edge", "key-a").unwrap();
        vault.put("phone", "key-b").unwrap();

        let raw = fs::read_to_string(&vault.path).unwrap();
        assert!(raw.starts_with(ansible_vault::HEADER), "{raw}");

        let fresh = Vault {
            path: vault.path.clone(),
            password_file: vault.password_file.clone(),
            ..Vault::default()
        };
        let keys = fresh.private_keys().unwrap();
        assert_eq!(keys["edge"], "key-a");
        assert_eq!(keys["phone"], "key-b");
        assert!(vault.put("edge", "again").is_err());

        // SSH host keys sit beside them, and neither touches the other.
        let keys = HostKeys::from([
            ("ssh_host_ed25519_key".to_string(), "PRIVATE\n".to_string()),
            (
                "ssh_host_ed25519_key.pub".to_string(),
                "ssh-ed25519 AAA\n".to_string(),
            ),
        ]);
        assert!(fresh.ssh_host_keys("edge").unwrap().is_empty());
        assert!(fresh.put_ssh_host_keys("edge", &keys).unwrap());
        assert!(!fresh.put_ssh_host_keys("edge", &keys).unwrap());
        assert!(fresh.replace("phone", "key-c").unwrap());
        assert!(!fresh.replace("phone", "key-c").unwrap());
        let again = Vault {
            path: vault.path.clone(),
            password_file: vault.password_file.clone(),
            ..Vault::default()
        };
        assert_eq!(again.ssh_host_keys("edge").unwrap(), keys);
        assert_eq!(again.private_keys().unwrap()["phone"], "key-c");
        assert_eq!(again.private_keys().unwrap()["edge"], "key-a");
    }
}
