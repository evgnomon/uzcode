// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-secret` — generate secrets and manage the ansible-vault secret stores.
//!
//! Installed under the names of the tools it replaces (`getsecret`,
//! `keychain`, `rchain`, `ghchain`, `ensure_vault`, `ensure_secret`,
//! `rotate_keychain_pass`), it behaves as they did. `encrypt`,
//! `decrypt`, `server`, `serve` and `cert` hand over to `uz-secret-encrypt`,
//! `uz-secret-decrypt`, `uz-secret-server` and `uz-secret-cert`.

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use uz::password::{self, Charset};
use uz::secret::{self, Store};
use uz::{backup, cli, dispatch};
use zeroize::Zeroizing;

const SUMMARY: &str =
    "generate secrets, manage the ansible-vault secret stores and back up SSH, GPG and kube keys";

/// Generate secrets and manage the ansible-vault secret stores.
///
/// A store is `<name>.yaml`, encrypted with ansible-vault, next to its
/// password `<name>.vault.asc`, encrypted with gpg to `gpg.key`, in
/// ~/src/github.com/$USER/config/secrets. Without a name the default store
/// (`secrets.yaml`) is used; with --repo the current repository's
/// (`<org>_<repo>`), or `<org>_<repo>_<name>` when a name is given too.
///
/// With a profile active (see `uz profile`), the stores are the profile's
/// own, in secrets/<profile>, encrypted to its own GPG key.
///
/// A vault password in the desktop keyring is read from there first, with
/// no YubiKey: `uz secret keyring sync` copies them in once, and `uz secret
/// keyring check` says what uz's commands need that is still missing.
#[derive(Parser)]
#[command(name = "uz secret", bin_name = "uz secret", version = env!("UZCODE_VERSION"))]
struct Cli {
    /// Where vault passwords are kept: gpg (`<name>.vault.asc`, the
    /// default), keyring (the desktop's Secret Service) or command
    /// (`password_command`, which prints one). Also UZ_PASSWORD_STORE, or
    /// `password_store:` under `uz:` in config.yaml or a profile. A password
    /// still in a `.asc` file is found either way.
    #[arg(long, global = true, value_name = "STORE")]
    password_store: Option<String>,

    /// Let gpg ask for the GPG key's PIN (and the keyring to be unlocked)
    /// even without a terminal, as a desktop pinentry can. Without it, and
    /// without a terminal, a vault password only gpg has is an error that
    /// names it, never a wait. Also UZ_PINENTRY=1, or `pinentry: true`.
    #[arg(long, global = true)]
    pinentry: bool,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print a random password drawn from the OS random source.
    Gen {
        /// Length of the password.
        #[arg(short, long, default_value_t = 32)]
        length: usize,

        /// Leave letters out.
        #[arg(long)]
        no_letters: bool,

        /// Leave digits out.
        #[arg(long)]
        no_digits: bool,

        /// Leave symbols out.
        #[arg(long)]
        no_symbols: bool,
    },
    /// Print a store's secrets as JSON (was `getsecret`).
    Get {
        #[command(flatten)]
        name: Name,

        /// Print only this field, as `jq -r .FIELD` would (e.g. `hetzner.prod`).
        #[arg(short, long)]
        field: Option<String>,
    },
    /// Edit a store in $EDITOR, creating it if needed (was `keychain`,
    /// `rchain`, `ghchain`).
    Edit {
        #[command(flatten)]
        name: Name,
    },
    /// Add secrets to a store without an editor: a YAML mapping on stdin,
    /// whose top-level keys are appended (never on the command line, where
    /// it would land in the shell's history). A key the store has already
    /// is left alone: that's `edit`'s.
    Add {
        #[command(flatten)]
        name: Name,
    },
    /// Put one value in a store: the value is stdin, a JSON mapping or text.
    /// With `secrets_vault` set it goes to the password vault.
    Set {
        #[command(flatten)]
        name: Name,
        /// Where, e.g. `mail.clusterlean`.
        #[arg(short, long, value_name = "PATH")]
        field: String,
        /// Why it's kept, for the notes of its item in the vault.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Move top-level keys of a store's file to the password vault, where
    /// uz reads them from then on (`secrets_vault` under `uz:` names the
    /// kubeconfig context whose vault it is). Each is read back and compared
    /// before it leaves the file.
    ToVault {
        #[command(flatten)]
        name: Name,
        #[arg(short, long = "field", value_name = "KEY", required = true)]
        fields: Vec<String>,
        /// Why it's kept, for the items' notes.
        #[arg(long)]
        reason: String,
    },
    /// Take top-level keys out of a store's file.
    Remove {
        #[command(flatten)]
        name: Name,
        #[arg(short, long = "field", value_name = "KEY", required = true)]
        fields: Vec<String>,
    },
    /// Create a store's password and secret file if missing, then print the
    /// secret file's path (was `ensure_secret`, `ensure_vault`).
    Ensure {
        #[command(flatten)]
        name: Name,

        /// What to print once the store exists.
        #[arg(long, value_enum, default_value_t = Print::File)]
        print: Print,
    },
    /// Re-encrypt a store under a new random password (was
    /// `rotate_keychain_pass`).
    Rotate {
        #[command(flatten)]
        name: Name,
    },
    /// Move a store's vault password to another password store (gpg,
    /// keyring or command), and forget it where it was.
    Move {
        #[command(flatten)]
        name: Name,

        /// The password store to move it to.
        #[arg(long, value_name = "STORE")]
        to: String,
    },
    /// Print where a store's vault password is kept.
    Where {
        #[command(flatten)]
        name: Name,
    },
    /// The desktop keyring (GNOME Keyring, through the Secret Service):
    /// where the stores' vault passwords are read from first, so they open
    /// with nobody there, no YubiKey.
    Keyring {
        #[command(subcommand)]
        command: KeyringCmd,
    },
    /// Save your ~/.ssh, ~/.gnupg and ~/.kube to a password encrypted tar.gz,
    /// with their modes. Under sudo they are the sudo user's.
    Backup {
        /// The archive to write [default:
        /// <hostname>-secrets-<YYYYMMDD>.tar.gz.asc].
        file: Option<PathBuf>,

        #[command(flatten)]
        kinds: KindFlags,

        /// Write a plain tar.gz, without asking for a password.
        #[arg(long)]
        no_password: bool,

        /// Take the secrets of the system mounted at DIR instead of /.
        #[arg(long, value_name = "DIR", default_value = "/")]
        root: PathBuf,
    },
    /// Put the secrets of a `uz secret backup` back into your home, with the
    /// same modes, owned by you, whatever your username is here. Existing
    /// files are kept. An encrypted backup asks for its password.
    Restore {
        /// The archive to restore.
        file: PathBuf,

        #[command(flatten)]
        kinds: KindFlags,

        /// Replace existing files.
        #[arg(short, long)]
        force: bool,

        /// Restore into the system mounted at DIR instead of /.
        #[arg(long, value_name = "DIR", default_value = "/")]
        root: PathBuf,
    },
    /// Encrypt a file to <file>.asc with a password and remove the original.
    #[command(disable_help_flag = true)]
    Encrypt {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Manage X.509 certificates and trust (`uz secret cert` lists its commands).
    #[command(disable_help_flag = true)]
    Cert {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Decrypt a <file>.asc written by `uz secret encrypt`, keeping it.
    #[command(disable_help_flag = true)]
    Decrypt {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// The SSH key authenticated secret manager: upsert, read and serve
    /// secrets (was `secd`).
    #[command(disable_help_flag = true)]
    Server {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Serve the SSH key authenticated secret manager over HTTP (same as
    /// `uz secret server serve`).
    #[command(disable_help_flag = true)]
    Serve {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
}

#[derive(Subcommand)]
enum KeyringCmd {
    /// Copy the vault passwords of the stores uz's commands need into the
    /// keyring, keeping them where they are (the GPG key's PIN is asked
    /// once, a desktop pinentry does without a terminal; a YubiKey wants a
    /// touch per store), then say which secrets still can't be had without
    /// the GPG key. Any store read with the key later gets its copy too.
    Sync {
        /// Only these stores [default: the ones uz's commands need].
        names: Vec<String>,
        /// Every store, not only the ones uz's commands need.
        #[arg(long, conflicts_with = "names")]
        all: bool,
    },
    /// Say which secrets uz's commands need (mail accounts, provider
    /// tokens, the Cloudflare token, S3 keys) and where each comes from with
    /// nobody there: the environment, or a store the keyring opens. Never
    /// asks for anything; fails when one is missing.
    Check,
}

#[derive(Args)]
struct Name {
    /// Use the current repository's store (`<org>_<repo>[_NAME]`).
    #[arg(short, long)]
    repo: bool,

    /// Store name; with --repo, a suffix to the repository's name.
    name: Option<String>,
}

impl Name {
    fn resolve(&self) -> String {
        let name = self.name.clone().unwrap_or_default();
        match (self.repo, name.is_empty()) {
            (false, _) => name,
            (true, true) => repofqn::fqn(),
            (true, false) => format!("{}_{name}", repofqn::fqn()),
        }
    }

    fn store(&self) -> anyhow::Result<Store> {
        Store::open(&self.resolve())
    }
}

#[derive(Args)]
struct KindFlags {
    /// Leave the SSH keys out.
    #[arg(long)]
    no_ssh: bool,

    /// Leave the GPG keys out.
    #[arg(long)]
    no_gpg: bool,

    /// Leave the kubeconfigs out.
    #[arg(long)]
    no_kube: bool,
}

impl KindFlags {
    fn kinds(&self) -> backup::Kinds {
        backup::Kinds {
            ssh: !self.no_ssh,
            gpg: !self.no_gpg,
            kube: !self.no_kube,
        }
    }
}

/// Asks twice for the password to encrypt a backup with.
fn new_password() -> anyhow::Result<Zeroizing<String>> {
    let password = cli::prompt_password("enter backup password: ")?;
    if password.is_empty() {
        anyhow::bail!("empty password; use --no-password for a plain archive");
    }
    if *password != *cli::prompt_password("verify backup password: ")? {
        anyhow::bail!("passwords do not match");
    }
    Ok(password)
}

/// Prints what a backup or restore skipped.
fn warn(report: &backup::Report) {
    for warning in &report.warnings {
        eprintln!("uz-secret: {warning}");
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Print {
    /// The secret file's path.
    File,
    /// The name the password is kept under, `<name>.asc`.
    Vault,
}

/// The `uz secret` arguments a legacy tool name stands for.
fn legacy(program: &str) -> Option<&'static [&'static str]> {
    Some(match program {
        "getsecret" => &["get"],
        "keychain" => &["edit"],
        "rchain" => &["edit", "--repo"],
        "ghchain" => &["edit", "--repo", "github"],
        "ensure_secret" => &["ensure", "--repo", "--print", "file"],
        "ensure_vault" => &["ensure", "--repo", "--print", "vault"],
        "rotate_keychain_pass" => &["rotate"],
        _ => return None,
    })
}

/// The command line with a legacy program name expanded into its
/// subcommand. The legacy tools took at most a store name, which follows.
fn args() -> Vec<OsString> {
    let mut args: Vec<OsString> = std::env::args_os().collect();
    let program = args
        .first()
        .and_then(|a| Path::new(a).file_name())
        .and_then(|a| a.to_str())
        .unwrap_or_default()
        .to_string();
    if let Some(expansion) = legacy(&program) {
        let rest = args.split_off(1);
        args.extend(expansion.iter().map(OsString::from));
        args.extend(rest);
    }
    args
}

fn run(cmd: Cmd) -> anyhow::Result<ExitCode> {
    match cmd {
        Cmd::Gen {
            length,
            no_letters,
            no_digits,
            no_symbols,
        } => {
            let charset = Charset {
                letters: !no_letters,
                digits: !no_digits,
                symbols: !no_symbols,
            };
            println!("{}", password::generate(length, charset)?);
        }
        Cmd::Get { name, field } => {
            let secrets = name.store()?.get()?;
            match field {
                None => println!("{secrets}"),
                Some(path) => match secret::field(&secrets, &path) {
                    Some(value) => println!("{}", secret::raw(value)),
                    None => anyhow::bail!("no field '{path}'"),
                },
            }
        }
        Cmd::Edit { name } => name.store()?.edit()?,
        Cmd::Add { name } => {
            let mut yaml = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut yaml)?;
            let store = name.store()?;
            let added = store.add(&yaml)?;
            println!("added {} to {}", added.join(", "), store.label());
        }
        Cmd::Set {
            name,
            field,
            reason,
        } => {
            let mut text = zeroize::Zeroizing::new(String::new());
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)?;
            let value = match serde_json::from_str(&text) {
                Ok(value @ serde_json::Value::Object(_)) => value,
                _ => serde_json::json!(text.trim_end_matches(['\r', '\n'])),
            };
            if value == "" {
                anyhow::bail!("the value is read from stdin, and there is none");
            }
            let store = name.store()?;
            let changed = store.set_because(&field, value, reason.as_deref())?;
            println!(
                "{field} in {}: {}",
                store.label(),
                if changed { "changed" } else { "as it was" }
            );
        }
        Cmd::ToVault {
            name,
            fields,
            reason,
        } => {
            let store = name.store()?;
            // Someone is there to touch the key, for one only gpg opens.
            store.to_vault(&fields, &reason)?;
            println!("{} of {}: in the vault", fields.join(", "), store.label());
        }
        Cmd::Remove { name, fields } => {
            let store = name.store()?;
            store.remove(&fields)?;
            println!("removed {} from {}", fields.join(", "), store.label());
        }
        Cmd::Ensure { name, print } => {
            let store = name.store()?;
            store.ensure()?;
            match print {
                Print::File => println!("{}", store.secret_file.display()),
                Print::Vault => println!("{}", store.vault_name),
            }
        }
        Cmd::Rotate { name } => name.store()?.rotate()?,
        Cmd::Move { name, to } => {
            let store = name.store()?;
            let profile = uz::profile::Profile::load()?;
            let to = secret::PasswordStore::named(&to, &secret::dir(), profile.gpg_key)?;
            println!("{}: {}", store.vault_name, store.move_password(&to)?);
        }
        Cmd::Where { name } => {
            let store = name.store()?;
            println!("{}: {}", store.vault_name, store.password_location()?);
        }
        Cmd::Keyring { command } => return keyring(command),
        Cmd::Backup {
            file,
            kinds,
            no_password,
            root,
        } => {
            let password = if no_password {
                None
            } else {
                Some(new_password()?)
            };
            let file = file.unwrap_or_else(|| backup::default_name(password.is_some()).into());
            let password = password.as_ref().map(|p| p.as_bytes());
            let report = backup::backup(&root, kinds.kinds(), &file, password)?;
            warn(&report);
            println!(
                "Saved {} entries ({}) to {}",
                report.done.len(),
                backup::counts(&report),
                file.display()
            );
        }
        Cmd::Restore {
            file,
            kinds,
            force,
            root,
        } => {
            let report = backup::restore(&file, &root, kinds.kinds(), force, || {
                Ok(cli::prompt_password("enter backup password: ")?)
            })?;
            warn(&report);
            for path in &report.done {
                println!("/{}", path.display());
            }
            if !report.kept.is_empty() {
                eprintln!(
                    "uz-secret: kept {} existing files; use -f to replace them",
                    report.kept.len()
                );
            }
            println!(
                "Restored {} entries ({})",
                report.done.len(),
                backup::counts(&report)
            );
        }
        Cmd::Encrypt { args } => return Ok(dispatch::exec("uz-secret-encrypt", args)),
        Cmd::Decrypt { args } => return Ok(dispatch::exec("uz-secret-decrypt", args)),
        Cmd::Server { args } => return Ok(dispatch::exec("uz-secret-server", args)),
        Cmd::Cert { args } => return Ok(dispatch::exec("uz-secret-cert", args)),
        Cmd::Serve { args } => {
            return Ok(dispatch::exec(
                "uz-secret-server",
                ["serve".into()].into_iter().chain(args),
            ));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn keyring(command: KeyringCmd) -> anyhow::Result<ExitCode> {
    let needs = secret::needs::needs();
    if let KeyringCmd::Sync { names, all } = command {
        // Run by the user, who is there to touch the key.
        secret::password_store::allow_prompts();
        let named = !names.is_empty();
        let names = match (all, names.is_empty()) {
            (true, _) => secret::store_names()?,
            (false, true) => secret::needs::stores(&needs),
            (false, false) => names,
        };
        let mut stores = Vec::new();
        for name in names {
            let store = Store::open(&name)?;
            // A store that isn't there needs no password.
            if named || store.secret_file.is_file() {
                stores.push(store);
            }
        }
        let touches = stores.iter().filter(|s| !s.in_keyring()).count();
        if touches > 1 {
            println!(
                "{touches} vault passwords to copy: a YubiKey whose decryption key wants a touch \
                 asks for one each, the PIN only once\n"
            );
        }
        let mut failed = 0;
        for store in stores {
            match store.copy_to_keyring() {
                Ok(secret::Copied::Already) => {
                    println!("{}: in the keyring already", store.vault_name)
                }
                Ok(secret::Copied::From(from)) => {
                    println!("{}: copied from {from}", store.vault_name)
                }
                Ok(secret::Copied::Nowhere) => {
                    println!("{}: no vault password anywhere", store.vault_name)
                }
                Err(err) => {
                    failed += 1;
                    eprintln!("uz-secret: {}: {err:#}", store.vault_name);
                }
            }
        }
        if failed > 0 {
            eprintln!("uz-secret: {failed} store(s) not copied");
        }
        println!();
    }
    let found = secret::needs::check(&needs);
    let (text, missing) = secret::needs::report(&needs, &found);
    print!("{text}");
    if missing == 0 {
        return Ok(ExitCode::SUCCESS);
    }
    eprintln!(
        "uz-secret: {missing} secret(s) can't be had without the GPG key or aren't anywhere \
         yet; `uz secret keyring sync` copies the vault passwords into the keyring"
    );
    Ok(ExitCode::FAILURE)
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--summary") {
        println!("{SUMMARY}");
        return ExitCode::SUCCESS;
    }
    // The secrets are only ever edited in vi, which on these machines is the
    // hardened lib/vi: no plugins, backups or swap files holding plaintext.
    // SAFETY: no other threads exist yet.
    unsafe { std::env::set_var("EDITOR", "vi") };
    let cli = Cli::parse_from(args());
    // The command line wins over the environment and the config, which
    // `uz::flag::value` reads.
    if let Some(store) = &cli.password_store {
        // SAFETY: still no other threads.
        unsafe { std::env::set_var("UZ_PASSWORD_STORE", store) };
    }
    if cli.pinentry {
        secret::password_store::allow_prompts();
    }
    match run(cli.command) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("uz-secret: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_cli_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn every_legacy_expansion_parses() {
        for program in [
            "getsecret",
            "keychain",
            "rchain",
            "ghchain",
            "ensure_secret",
            "ensure_vault",
            "rotate_keychain_pass",
        ] {
            let mut args = vec!["uz-secret"];
            args.extend(legacy(program).unwrap());
            assert!(Cli::try_parse_from(&args).is_ok(), "{program}");
        }
        assert!(legacy("uz-secret").is_none());
    }

    #[test]
    fn handovers_keep_every_argument() {
        for (sub, words) in [
            ("encrypt", vec!["-f", "a.txt"]),
            ("decrypt", vec!["-h"]),
            ("server", vec!["read", "-h"]),
            ("serve", vec!["--help"]),
            ("cert", vec!["p12", "-h"]),
        ] {
            let mut argv = vec!["uz-secret", sub];
            argv.extend(&words);
            let args = match Cli::try_parse_from(&argv).unwrap().command {
                Cmd::Encrypt { args }
                | Cmd::Decrypt { args }
                | Cmd::Server { args }
                | Cmd::Serve { args }
                | Cmd::Cert { args } => args,
                _ => panic!("{sub}"),
            };
            assert_eq!(args, words, "{sub}");
        }
    }
}
