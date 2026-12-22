// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Identity and access: groups, roles and permissions, with nothing allowed
//! by default (ADR-0003, `docs/adr/ADR-0003-identity-and-access.md`).
//!
//! - A **permission** is named `area.action` ([`PERMISSIONS`]).
//! - A **role** is a named set of permissions. A user holds one directly,
//!   optionally until a time (`user_roles`).
//! - A **group** holds members and roles; its members hold its roles for as
//!   long as they're in it (`groups`, `group_members`).
//! - What a user may do is the union of what their current roles and their
//!   groups' roles give ([`permissions`]). A user with neither gets nothing.
//!
//! Roles and groups come with the code: migrations seed them, on every
//! database instance, so each instance has the whole of `roles` and
//! `groups`. Who holds which is data, kept with the user (`user_roles`,
//! `group_members` live on the user's own instance), so what a request may
//! do is one query on the user's instance.
//!
//! `uz-agent-api` links this crate for now; it becomes iam.clusterlean.com
//! later (#170). Every function here takes the pool of the user's instance
//! and leaves finding it to the caller.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::{Result, bail};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;

/// A permission, and what it opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permission {
    pub name: &'static str,
    pub opens: &'static str,
}

const fn p(name: &'static str, opens: &'static str) -> Permission {
    Permission { name, opens }
}

/// Every permission there is. A permission is always over the caller's own
/// resources: `hosts.delete` deletes your hosts, not anyone's.
pub const PERMISSIONS: &[Permission] = &[
    p("hosts.list", "GET /hosts"),
    p("hosts.enroll", "POST /hosts/enrollments"),
    p("hosts.delete", "DELETE /hosts/{host}"),
    p("groups.list", "GET /groups"),
    p("groups.rotate", "POST /groups/{host}/{group}/rotate"),
    p("workspaces.list", "GET /workspaces"),
    p(
        "workspaces.manage",
        "making, starting, stopping and closing workspaces",
    ),
    p(
        "workspaces.shell",
        "a workspace's shell ticket (POST /workspaces/{host}/{name}/shell)",
    ),
    p(
        "shell.admin",
        "POST /hosts/{host}/shell and the cluster ID tokens for admin shells",
    ),
    p("servers.list", "GET /servers*"),
    p("servers.create", "POST /servers"),
    p("servers.delete", "DELETE /servers/{id}"),
    p(
        "catalog.sync",
        "POST /servers/sync, which writes the catalog every user shares",
    ),
    p("providers.credentials", "/providers/*/credentials"),
    p("tasks.list", "GET /tasks*"),
    p("tasks.cancel", "DELETE /tasks/{id}"),
    p("api_keys.manage", "/auth/api-keys*"),
    p("login.forgejo", "an OpenID Connect code for client forgejo"),
    p("membership.waived", "role member with no end"),
    p("iam.manage", "granting and taking away roles and groups"),
];

/// The permission named `name`, if there is one.
pub fn permission(name: &str) -> Option<&'static Permission> {
    PERMISSIONS.iter().find(|p| p.name == name)
}

/// What a user may do.
pub type Permissions = BTreeSet<String>;

/// Everything the user's current roles and groups give, in one query on
/// the user's instance. A user with no grant gets an empty set.
pub async fn permissions(pool: &PgPool, user_id: &Uuid) -> Result<Permissions> {
    let held: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT permission FROM (
             SELECT unnest(r.permissions) AS permission
               FROM user_roles ur JOIN roles r ON r.name = ur.role
              WHERE ur.user_id = $1 AND (ur.until IS NULL OR ur.until > now())
             UNION ALL
             SELECT unnest(r.permissions)
               FROM group_members gm
               JOIN groups g ON g.name = gm.group_name
               JOIN roles r ON r.name = ANY (g.roles)
              WHERE gm.user_id = $1
         ) AS held",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(held.into_iter().collect())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct Role {
    pub name: String,
    pub permissions: Vec<String>,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct Group {
    pub name: String,
    pub roles: Vec<String>,
    pub description: String,
}

/// A role a user holds directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct RoleGrant {
    pub role: String,
    /// When it ends; `None` holds it until it's taken away.
    pub until: Option<DateTime<Utc>>,
    pub granted_by: String,
    pub granted_at: DateTime<Utc>,
}

impl RoleGrant {
    pub fn current(&self, now: DateTime<Utc>) -> bool {
        self.until.is_none_or(|until| until > now)
    }
}

/// A group a user is in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct Membership {
    pub group_name: String,
    pub granted_by: String,
    pub granted_at: DateTime<Utc>,
}

/// Why a user holds a permission.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "from", rename_all = "snake_case")]
pub enum Reason {
    /// A role held directly.
    Role {
        role: String,
        until: Option<DateTime<Utc>>,
    },
    /// A role of a group the user is in.
    Group { role: String, group: String },
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reason::Role { role, until: None } => write!(f, "{role}"),
            Reason::Role {
                role,
                until: Some(until),
            } => write!(f, "{role} until {}", until.format("%Y-%m-%d %H:%M UTC")),
            Reason::Group { role, group } => write!(f, "{role} through {group}"),
        }
    }
}

/// Everything a user has been given, and the roles and groups it names:
/// what `iam show` lists.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Grants {
    pub roles: Vec<RoleGrant>,
    pub groups: Vec<Membership>,
    /// The definitions of the groups in `groups`.
    pub group_defs: Vec<Group>,
    /// The definitions of every role held, directly or through a group.
    pub role_defs: Vec<Role>,
}

impl Grants {
    /// Each permission the user holds at `now`, with every reason they do.
    /// Its keys are what [`permissions`] answers.
    pub fn permissions(&self, now: DateTime<Utc>) -> BTreeMap<String, BTreeSet<Reason>> {
        let role = |name: &str| self.role_defs.iter().find(|r| r.name == name);
        let mut held: BTreeMap<String, BTreeSet<Reason>> = BTreeMap::new();
        let mut give = |role: &Role, reason: Reason| {
            for permission in &role.permissions {
                held.entry(permission.clone())
                    .or_default()
                    .insert(reason.clone());
            }
        };
        for grant in self.roles.iter().filter(|g| g.current(now)) {
            if let Some(def) = role(&grant.role) {
                give(
                    def,
                    Reason::Role {
                        role: grant.role.clone(),
                        until: grant.until,
                    },
                );
            }
        }
        for membership in &self.groups {
            let Some(group) = self
                .group_defs
                .iter()
                .find(|g| g.name == membership.group_name)
            else {
                continue;
            };
            for name in &group.roles {
                if let Some(def) = role(name) {
                    give(
                        def,
                        Reason::Group {
                            role: name.clone(),
                            group: group.name.clone(),
                        },
                    );
                }
            }
        }
        held
    }
}

/// Everything `user_id` has been given, ended roles included.
pub async fn grants(pool: &PgPool, user_id: &Uuid) -> Result<Grants> {
    let roles: Vec<RoleGrant> = sqlx::query_as(
        "SELECT role, until, granted_by, granted_at FROM user_roles
          WHERE user_id = $1 ORDER BY role",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    let groups: Vec<Membership> = sqlx::query_as(
        "SELECT group_name, granted_by, granted_at FROM group_members
          WHERE user_id = $1 ORDER BY group_name",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    let group_names: Vec<&str> = groups.iter().map(|g| g.group_name.as_str()).collect();
    let group_defs: Vec<Group> = sqlx::query_as(
        "SELECT name, roles, description FROM groups WHERE name = ANY ($1) ORDER BY name",
    )
    .bind(&group_names)
    .fetch_all(pool)
    .await?;
    let mut role_names: BTreeSet<&str> = roles.iter().map(|r| r.role.as_str()).collect();
    role_names.extend(
        group_defs
            .iter()
            .flat_map(|g| g.roles.iter().map(String::as_str)),
    );
    let role_names: Vec<&str> = role_names.into_iter().collect();
    let role_defs: Vec<Role> = sqlx::query_as(
        "SELECT name, permissions, description FROM roles WHERE name = ANY ($1) ORDER BY name",
    )
    .bind(&role_names)
    .fetch_all(pool)
    .await?;
    Ok(Grants {
        roles,
        groups,
        group_defs,
        role_defs,
    })
}

/// Every role there is.
pub async fn roles(pool: &PgPool) -> Result<Vec<Role>> {
    Ok(
        sqlx::query_as("SELECT name, permissions, description FROM roles ORDER BY name")
            .fetch_all(pool)
            .await?,
    )
}

/// Every group there is.
pub async fn groups(pool: &PgPool) -> Result<Vec<Group>> {
    Ok(
        sqlx::query_as("SELECT name, roles, description FROM groups ORDER BY name")
            .fetch_all(pool)
            .await?,
    )
}

fn unknown(kind: &str, name: &str, known: Vec<String>) -> anyhow::Error {
    anyhow::anyhow!(
        "there is no {kind} {name:?}; there are: {}",
        if known.is_empty() {
            "none".to_string()
        } else {
            known.join(", ")
        }
    )
}

/// Give `user_id` role `role` until `until` (`None`: until it's taken
/// away). Giving a role the user holds already replaces its end, and who
/// gave it.
pub async fn grant_role(
    pool: &PgPool,
    user_id: &Uuid,
    role: &str,
    until: Option<DateTime<Utc>>,
    granted_by: &str,
) -> Result<()> {
    let known = roles(pool).await?;
    if !known.iter().any(|r| r.name == role) {
        bail!(unknown(
            "role",
            role,
            known.into_iter().map(|r| r.name).collect()
        ));
    }
    sqlx::query(
        "INSERT INTO user_roles (user_id, role, until, granted_by, granted_at)
         VALUES ($1, $2, $3, $4, now())
         ON CONFLICT (user_id, role) DO UPDATE
            SET until = EXCLUDED.until, granted_by = EXCLUDED.granted_by,
                granted_at = EXCLUDED.granted_at",
    )
    .bind(user_id)
    .bind(role)
    .bind(until)
    .bind(granted_by)
    .execute(pool)
    .await?;
    Ok(())
}

/// Put `user_id` in group `group`. Already in it is fine.
pub async fn join_group(
    pool: &PgPool,
    user_id: &Uuid,
    group: &str,
    granted_by: &str,
) -> Result<()> {
    let known = groups(pool).await?;
    if !known.iter().any(|g| g.name == group) {
        bail!(unknown(
            "group",
            group,
            known.into_iter().map(|g| g.name).collect()
        ));
    }
    sqlx::query(
        "INSERT INTO group_members (user_id, group_name, granted_by, granted_at)
         VALUES ($1, $2, $3, now())
         ON CONFLICT (user_id, group_name) DO NOTHING",
    )
    .bind(user_id)
    .bind(group)
    .bind(granted_by)
    .execute(pool)
    .await?;
    Ok(())
}

/// Take role `role` away from `user_id`; whether they held it.
pub async fn revoke_role(pool: &PgPool, user_id: &Uuid, role: &str) -> Result<bool> {
    let done = sqlx::query("DELETE FROM user_roles WHERE user_id = $1 AND role = $2")
        .bind(user_id)
        .bind(role)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() > 0)
}

/// Take `user_id` out of group `group`; whether they were in it.
pub async fn leave_group(pool: &PgPool, user_id: &Uuid, group: &str) -> Result<bool> {
    let done = sqlx::query("DELETE FROM group_members WHERE user_id = $1 AND group_name = $2")
        .bind(user_id)
        .bind(group)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role(name: &str, permissions: &[&str]) -> Role {
        Role {
            name: name.into(),
            permissions: permissions.iter().map(|p| p.to_string()).collect(),
            description: String::new(),
        }
    }

    #[test]
    fn permission_names_are_area_action_and_unique() {
        let mut seen = BTreeSet::new();
        for p in PERMISSIONS {
            let (area, action) = p.name.split_once('.').expect(p.name);
            assert!(!area.is_empty() && !action.is_empty(), "{}", p.name);
            assert!(seen.insert(p.name), "{} twice", p.name);
        }
        assert!(permission("hosts.enroll").is_some());
        assert!(permission("hosts.everything").is_none());
    }

    #[test]
    fn nothing_given_is_nothing_held() {
        assert!(Grants::default().permissions(Utc::now()).is_empty());
    }

    #[test]
    fn reasons_name_the_role_and_the_group() {
        let now = Utc::now();
        let grants = Grants {
            roles: vec![
                RoleGrant {
                    role: "trial".into(),
                    until: Some(now + chrono::Duration::days(7)),
                    granted_by: "test".into(),
                    granted_at: now,
                },
                RoleGrant {
                    role: "old".into(),
                    until: Some(now - chrono::Duration::days(1)),
                    granted_by: "test".into(),
                    granted_at: now,
                },
            ],
            groups: vec![Membership {
                group_name: "staff".into(),
                granted_by: "test".into(),
                granted_at: now,
            }],
            group_defs: vec![Group {
                name: "staff".into(),
                roles: vec!["member".into(), "staff".into()],
                description: String::new(),
            }],
            role_defs: vec![
                role("member", &["hosts.list"]),
                role("staff", &["membership.waived"]),
                role("trial", &["hosts.list"]),
                role("old", &["iam.manage"]),
            ],
        };
        let held = grants.permissions(now);
        assert_eq!(
            held.keys().map(String::as_str).collect::<Vec<_>>(),
            ["hosts.list", "membership.waived"],
            "an ended role gives nothing"
        );
        let why: Vec<String> = held["hosts.list"].iter().map(Reason::to_string).collect();
        assert_eq!(why.len(), 2);
        assert!(why[0].starts_with("trial until "), "{why:?}");
        assert_eq!(why[1], "member through staff");
        assert_eq!(
            held["membership.waived"]
                .iter()
                .map(Reason::to_string)
                .collect::<Vec<_>>(),
            ["staff through staff"]
        );
    }
}
