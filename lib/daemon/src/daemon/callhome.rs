// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Calling home, as a daemon module: registering the host with
//! uzcode.ai once the install command from the console's Hosts page (or
//! `uz daemon register`, or a group node's join bundle, #139) delivered a
//! token, then a
//! heartbeat every few minutes with the daemon's version, the uptime,
//! how every other module did and, from a Kubernetes controller, its
//! cluster's workspaces. See [`crate::callhome`].
//!
//! A host enrolled to run a single-node cluster (#145) gets its kube
//! settings with the answers, and the module writes them to
//! [`kube::SETTINGS_PATH`] when there are none, so the kube module sets
//! k3s up as for any controller. Settings already there are the admin's
//! (`uz kube`) and are left alone.
//!
//! Without a token or a registration it does nothing. A token the API
//! turns down (used, or it ran out) is dropped, and so is the
//! registration of a host that was removed in the console, so a host never
//! keeps knocking on a door that's closed. The API being out of reach is
//! only a note in the journal and another try on the next tick.

use std::fs;
use std::path::Path;
use std::time::Instant;

use endpoints::Endpoints;

use crate::callhome::{self, Answer, Facts, Registered, Settings, State};
use crate::daemon::{Module, host};
use crate::error::{Context, Result};
use crate::kube;

/// Where a user gets the command that installs the daemon with a new
/// enrollment token, which is what turns calling home on (#82, #86).
/// The console next to the API at `endpoint` when the host has one, else
/// the one `UZ_UZCODE_SITE` names, else uzcode.ai.
fn hosts_page(endpoint: Option<&str>) -> String {
    let site = endpoint
        .and_then(endpoints::site_of)
        .or_else(|| Endpoints::from_env().ok().map(|e| e.site))
        .unwrap_or_else(|| endpoints::SITE.into());
    format!("{site}/hosts")
}

#[derive(Default)]
pub struct CallHome {
    /// When the next heartbeat is due; `None` for right away.
    next: Option<Instant>,
}

impl Module for CallHome {
    fn name(&self) -> &'static str {
        "callhome"
    }

    fn reconcile(&mut self, force: bool) -> Result<()> {
        if let Some(settings) = Settings::load(callhome::SETTINGS_PATH)? {
            register(&settings)?;
            self.next = None;
        }

        let Some(state) = State::load(callhome::STATE_PATH)? else {
            if force {
                eprintln!(
                    "callhome: off; the install command on {} turns it on",
                    hosts_page(None)
                );
            }
            return Ok(());
        };
        if !force && self.next.is_some_and(|next| Instant::now() < next) {
            return Ok(());
        }

        match callhome::heartbeat(&state, &super::statuses(), crate::relay::report())? {
            Answer::Ok(Registered {
                value: seconds,
                kube,
            }) => {
                take_kube(kube.as_ref(), kube::SETTINGS_PATH)?;
                let changed = seconds != state.heartbeat_seconds;
                let state = State {
                    heartbeat_seconds: seconds,
                    ..state
                };
                if force {
                    eprintln!(
                        "callhome: calling {} every {}s",
                        state.endpoint,
                        state.interval().as_secs()
                    );
                }
                self.next = Some(Instant::now() + state.interval());
                if changed {
                    save(&state)?;
                }
            }
            Answer::Refused(detail) => {
                forget(callhome::STATE_PATH)?;
                eprintln!(
                    "callhome: {} doesn't know this host any more ({detail}); stopped calling. \
                     The install command on {} registers it again",
                    state.endpoint,
                    hosts_page(Some(&state.endpoint))
                );
            }
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Register with the delivered token and drop it: kept on success, a
/// token is no use again, and one the API turned down never will be.
fn register(settings: &Settings) -> Result<()> {
    let facts = Facts::gather(&settings.name)?;
    match callhome::register(settings, &facts)? {
        Answer::Ok(Registered { value: state, kube }) => {
            save(&state)?;
            eprintln!(
                "callhome: registered {} with {} as {}",
                facts.name, state.endpoint, state.id
            );
            take_kube(kube.as_ref(), kube::SETTINGS_PATH)?;
        }
        Answer::Refused(detail) => eprintln!(
            "callhome: {} turned the enrollment token down ({detail}); \
             {} hands out a new install command",
            settings.endpoint,
            hosts_page(Some(&settings.endpoint))
        ),
    }
    forget(callhome::SETTINGS_PATH)
}

/// Put the kube settings the API keeps for this host at `path` when there
/// are none: a host enrolled for a single-node cluster gets them as it
/// registers, and back should the file go. The kube module takes them up
/// on its next tick.
fn take_kube(settings: Option<&kube::Settings>, path: &str) -> Result<()> {
    if let Some(body) = kube_to_write(settings, path)? {
        host::put(path, body.as_bytes(), 0o600)?;
        eprintln!(
            "callhome: this host runs a single-node Kubernetes cluster, as its enrollment \
             asked; wrote {path}"
        );
    }
    Ok(())
}

/// What [`take_kube`] writes at `path`, if anything: the API's settings,
/// when it has some and there are none at `path` yet. Settings there are
/// the admin's (`uz kube`), and stay.
fn kube_to_write(settings: Option<&kube::Settings>, path: &str) -> Result<Option<String>> {
    match settings {
        Some(settings) if !Path::new(path).exists() => Ok(Some(settings.encode()?)),
        _ => Ok(None),
    }
}

fn save(state: &State) -> Result<()> {
    host::ensure_dir(callhome::STATE_DIR, 0o700)?;
    host::put(callhome::STATE_PATH, state.encode()?.as_bytes(), 0o600)?;
    Ok(())
}

fn forget(path: &str) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_ctx(|| format!("remove {path}"))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_apis_kube_settings_go_in_only_where_there_are_none() {
        let single = kube::Settings {
            enabled: true,
            no_traefik: true,
            api_from: Some(vec![]),
            ..kube::Settings::default()
        };
        let missing = "/nonexistent/uz/kube.toml";
        assert_eq!(kube_to_write(None, missing).unwrap(), None);
        let body = kube_to_write(Some(&single), missing).unwrap().unwrap();
        assert_eq!(kube::Settings::parse(&body).unwrap(), single);

        // A file there is the admin's: `uz kube` wrote or changed it.
        let theirs = std::env::temp_dir().join(format!("uz-kube-{}.toml", std::process::id()));
        fs::write(&theirs, "enabled = false\n").unwrap();
        let theirs_path = theirs.to_str().unwrap();
        assert_eq!(kube_to_write(Some(&single), theirs_path).unwrap(), None);
        fs::remove_file(&theirs).unwrap();
    }
}
