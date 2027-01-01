// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Environments (ADR-0008): what provider keys, hosts, servers and their
//! tasks belong to, in place of a user.
//!
//! The store takes an [`EnvironmentId`] for all of those and never a user's
//! id, so a query that mixes the two up doesn't compile.
//!
//! A call names its environment in its path, by id or by name, and gets a 404
//! without a grant there (`routes::access`). The old paths, which name none,
//! are about the caller's first one, whose id is their own (migration 0048):
//! [`EnvironmentId::first_of`]. It's the only one anyone can have until those
//! paths are gone.

use std::fmt;
use std::str::FromStr;

use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, sqlx::Type)]
#[sqlx(transparent)]
pub struct EnvironmentId(Uuid);

/// From a path or a setting, where it's written as its id.
impl FromStr for EnvironmentId {
    type Err = uuid::Error;

    fn from_str(id: &str) -> Result<Self, Self::Err> {
        id.trim().parse().map(Self)
    }
}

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

/// An environment, as someone with a grant in it sees it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Granted {
    pub id: EnvironmentId,
    /// None while its first owner hasn't picked a username.
    pub name: Option<String>,
    /// The roles they have there.
    pub roles: Vec<String>,
}
