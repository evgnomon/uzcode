// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Environments (ADR-0008): what provider keys, hosts, servers and their
//! tasks belong to, in place of a user.
//!
//! The store takes an [`EnvironmentId`] for all of those and never a user's
//! id, so a query that mixes the two up doesn't compile.
//!
//! Everyone has one environment so far: their first, whose id is their own
//! (migration 0047). So the routes, which don't name one yet, have only one
//! answer to which it is: [`EnvironmentId::first_of`] the caller.

use std::fmt;

use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, sqlx::Type)]
#[sqlx(transparent)]
pub struct EnvironmentId(Uuid);

impl EnvironmentId {
    /// The first environment of `user_id`, which every user has.
    pub fn first_of(user_id: &Uuid) -> Self {
        Self(*user_id)
    }

    pub fn as_uuid(&self) -> &Uuid {
        &self.0
    }
}

impl fmt::Display for EnvironmentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
