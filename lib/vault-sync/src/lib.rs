// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `vault-sync` (#265): the items of the password vault's `core`
//! organization, as Kubernetes Secrets. The names say it all: a collection
//! is a namespace, an item a Secret, and its fields the Secret's keys.
//!
//! * [`plan`] works out what a round should do, with no I/O.
//! * [`round`] does it: reads the vault and the Secrets, writes what
//!   differs, and restarts what uses it.
//!
//! What it leaves alone: a namespace without the label ([`OPT_IN`]), whose
//! Secrets its RBAC wouldn't let it touch either, a Secret that isn't
//! marked as its own ([`MANAGED_BY`]), and the Secret of an item that's
//! gone. It says so instead, in its log and its metrics.
//!
//! [`OPT_IN`]: uz::kube::roles::vault_sync::OPT_IN
//! [`MANAGED_BY`]: uz::kube::roles::vault_sync::MANAGED_BY

pub mod plan;
pub mod round;
