// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Shared implementation behind the `uz` command family.
//!
//! [`chat`] is `uz` itself, run with no command: the coding agent, and
//! [`claude`] and [`copilot`] its other model providers, the Claude
//! subscription and GitHub Copilot, each with the login that gets its token.
//! [`crypto`] carries the OpenSSL-compatible `aes-256-cbc` container format,
//! [`cli`] the option parsing and terminal helpers shared by `uz-secret-encrypt` and
//! `uz-secret-decrypt`, [`configure`] the parallel machine configurator behind
//! `uz-sync`, [`kube`] the same configurator for a Kubernetes cluster
//! behind `uz-kube-sync`, [`registry`] the tunnelled image transfer behind
//! `uz-image-push` and `uz-image-pull`, and [`password`], [`secret`] and [`repo`] the
//! generator and ansible-vault secret stores behind `uz-secret`, with
//! [`backup`] its SSH, GPG and kubeconfig backup.
//!
//! [`remote`] is `uz --remote`, the agent as a headless service, and
//! `uz --tui`, the chat that drives it from anywhere.
//!
//! [`flag`] reads a flag from the command line, a `UZ_` variable or the
//! user config.
//!
//! [`group`] and [`groups`] are the command groups (`uz image`,
//! `uz secret cert`, ...) that hand over to the standalone tools, found through [`dispatch`].
//! [`vm`] is `uz vm`, which adds the
//! cloud providers to the local machines of `vm`, and [`mail`] is `uz mail`,
//! which looks after the mail server on a cluster, and [`fs`] is `uz fs`,
//! buckets and objects on the cluster's S3 object storage, and [`logs`] is
//! `uz kube logs`, the container logs of the whole cluster, [`usage`] is
//! `uz kube usage`, its CPU, memory, disk and network, [`openrouter`] is
//! `uz agent usage`, the OpenRouter usage of the coding agent's own key (and
//! the Claude subscription's, see [`claude`]), and
//! [`workspace`] is `uz workspace` (`uz ws`), dev containers on the cluster,
//! and [`tries`] is `uz try`, dated scratch directories behind the `try`
//! shell function.

pub mod backup;
pub mod bitwarden;
pub mod chat;
pub mod ci;
pub mod claude;
pub mod cli;
pub mod configure;
pub mod copilot;
pub mod crypto;
pub mod dispatch;
pub mod dns;
pub mod endpoints;
pub mod flag;
pub mod forward;
pub mod fs;
pub mod group;
pub mod groups;
pub mod http;
pub mod kube;
pub mod login;
pub mod logs;
pub mod mail;
pub mod openrouter;
pub mod password;
pub mod pinentry;
pub mod profile;
pub mod providers;
pub mod registry;
pub mod remote;
pub mod secret;
pub mod tries;
pub mod usage;
pub mod vm;
pub mod wg;
pub mod work;
pub mod workspace;

use std::fmt;

/// Every failure the `uz` binaries report to the user.
#[derive(Debug)]
pub enum Error {
    /// Bad invocation; the caller prints its own usage text.
    Usage(String),
    /// Anything that went wrong while touching the filesystem.
    Io(String, std::io::Error),
    /// A file was not shaped the way the container format requires.
    Format(String),
    /// The password did not open the file.
    Decrypt,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(msg) => write!(f, "{msg}"),
            Error::Io(what, err) => write!(f, "{what}: {err}"),
            Error::Format(msg) => write!(f, "{msg}"),
            Error::Decrypt => write!(
                f,
                "decryption failed (wrong password, or file not produced by uz-secret-encrypt)"
            ),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
