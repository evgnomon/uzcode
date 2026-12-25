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
use serde::{Deserialize, Serialize};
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
    p(
        "iam.grant_privileged",
        "granting and taking away roles staff and owner, and places in group staff",
    ),
    p("work.read", "seeing work packages, their log and links"),
    p(
        "work.propose",
        "writing and editing work package proposals, drafts from issues among them",
    ),
    p(
        "work.approve",
        "approving a proposal into the backlog, pinning its body, or dropping it",
    ),
    p("work.plan", "the backlog's priority and order"),
    p(
        WORK_RUN,
        "drive's own: taking the next backlog package, parking, handing in for review, writing updates",
    ),
    p(
        "work.answer",
        "answering a parked package's decision, back into the backlog",
    ),
    p(
        "work.accept",
        "accepting a reviewed package as done, or sending it back with notes",
    ),
];

/// What drive's identity runs work with (ADR-0005), and nobody else holds.
pub const WORK_RUN: &str = "work.run";

/// The people's powers over work packages: never held with [`WORK_RUN`],
/// so whoever runs work can't approve, plan, answer or accept it, and
/// whoever does those can't pass for drive ([`run_apart`]).
pub const WORK_PEOPLE: &[&str] = &[
    "work.propose",
    "work.approve",
    "work.plan",
    "work.answer",
    "work.accept",
];

/// Everything on work packages but running them.
pub const WORK_OWNER: &str = "work-owner";
/// Proposing, answering and accepting, but not approving or planning.
pub const WORK_REVIEWER: &str = "work-reviewer";
/// Drive's role: [`WORK_RUN`] and reading, nothing else.
pub const WORK_AGENT: &str = "work-agent";

/// The roles over work packages, as migration `0007_work` seeds them.
pub const WORK_ROLES: &[(&str, &[&str])] = &[
    (
        WORK_OWNER,
        &[
            "work.read",
            "work.propose",
            "work.approve",
            "work.plan",
            "work.answer",
            "work.accept",
        ],
    ),
    (
        WORK_REVIEWER,
        &["work.read", "work.propose", "work.answer", "work.accept"],
    ),
    (WORK_AGENT, &["work.read", WORK_RUN]),
];

/// Drive's identity in every IAM, made by migration `0007_work` holding
/// [`WORK_AGENT`] only: no password, and an address no mail reaches, so
/// nobody logs in as it.
pub const DRIVE_USERNAME: &str = "uz-drive";
/// [`DRIVE_USERNAME`]'s address.
pub const DRIVE_EMAIL: &str = "uz-drive@agents.invalid";

/// The first of the people's work powers ([`WORK_PEOPLE`]) that `held`
/// would hold together with [`WORK_RUN`]: what keeps drive from approving,
/// answering or accepting its own work, however its roles are put
/// together. `None` when they stay apart.
pub fn run_apart(held: &Permissions) -> Option<&'static str> {
    if !held.contains(WORK_RUN) {
        return None;
    }
    WORK_PEOPLE.iter().copied().find(|p| held.contains(*p))
}

/// The permissions of ADR-0001's `staff` zone (#185): powers over what
/// every user shares, which only staff hold. Their routes answer only to
/// the mesh (through the bastion), never through the public edge, and
/// every call to them, let through or not, goes in the audit log: a line
/// under the [`AUDIT`] target in the server's log.
pub const STAFF_ONLY: &[&str] = &["catalog.sync", "iam.manage", GRANT_PRIVILEGED];

/// Whether `permission` is one of the [`STAFF_ONLY`] ones.
pub fn staff_only(permission: &str) -> bool {
    STAFF_ONLY.contains(&permission)
}

/// The log target staff calls are written under, the audit log.
pub const AUDIT: &str = "audit";

/// How long a passkey touch opens the [`STAFF_ONLY`] permissions for
/// (#186): a session, its tokens and their refreshes carry them this long
/// after the touch, then need a new one.
pub const TOUCH_HOURS: i64 = 12;

/// Whether a passkey touch at `at` still opens the [`STAFF_ONLY`]
/// permissions at `now`.
pub fn touch_holds(at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    at.is_some_and(|at| at <= now + chrono::Duration::minutes(1) && now - at < touch_window())
}

fn touch_window() -> chrono::Duration {
    chrono::Duration::hours(TOUCH_HOURS)
}

/// What a credential carries of `held`: all of it after a passkey touch
/// that still holds (`touched`, [`touch_holds`]), else everything but the
/// [`STAFF_ONLY`] permissions. ADR-0001 puts phishing-resistant MFA behind
/// staff powers, and a password, a mailed code or an API key aren't.
pub fn behind_touch(
    held: Permissions,
    touched: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Permissions {
    if touch_holds(touched, now) {
        return held;
    }
    held.into_iter().filter(|p| !staff_only(p)).collect()
}

/// The address a call came from, as the edge saw it: the last entry of
/// `X-Forwarded-For`, which Envoy adds after whatever the client sent.
pub fn forwarded_for(header: Option<&str>) -> Option<&str> {
    header?
        .rsplit(',')
        .next()
        .map(str::trim)
        .filter(|a| !a.is_empty())
}

/// The permission named `name`, if there is one.
pub fn permission(name: &str) -> Option<&'static Permission> {
    PERMISSIONS.iter().find(|p| p.name == name)
}

/// What a user may do.
pub type Permissions = BTreeSet<String>;

/// The role membership is: what a paying user does with their own
/// resources. It's held for a trial, for a paid period, or with no end
/// ([`WAIVED`]).
pub const MEMBER: &str = "member";

/// Holds [`MEMBER`] with no end, wherever the permission comes from.
pub const WAIVED: &str = "membership.waived";

/// Who gives the trial, in `user_roles.granted_by`.
pub const TRIAL: &str = "trial";

/// How long the trial lasts, from sign-up.
pub const TRIAL_DAYS: i64 = 7;

/// What `granted_by` starts with for a paid period: `billing:stripe`,
/// `billing:paddle`.
pub const BILLING: &str = "billing:";

/// The role and the group of the people running this IAM's company.
pub const STAFF: &str = "staff";

/// The role above [`STAFF`] (ADR-0004, #206): everything staff hold, and
/// [`GRANT_PRIVILEGED`].
pub const OWNER: &str = "owner";

/// What alone grants or takes away the [`PRIVILEGED`] roles, or a place in
/// a group giving one: so a staff member can't make anyone staff.
pub const GRANT_PRIVILEGED: &str = "iam.grant_privileged";

/// The roles only [`GRANT_PRIVILEGED`] gives or takes away.
pub const PRIVILEGED: &[&str] = &[STAFF, OWNER];

/// A change to what someone holds, as [`may_change`] weighs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change<'a> {
    /// Giving or taking away a role.
    Role(&'a str),
    /// Putting someone in a group or taking them out.
    Group(&'a str),
}

impl fmt::Display for Change<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Change::Role(role) => write!(f, "role {role}"),
            Change::Group(group) => write!(f, "group {group}"),
        }
    }
}

/// Why someone may not make a [`Change`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// It's a [`PRIVILEGED`] role, or a group giving one, and they haven't
    /// got [`GRANT_PRIVILEGED`].
    Privileged,
    /// It carries `permission`, which they haven't got: nobody grants
    /// more than they hold.
    Climbing { permission: String },
}

/// Whether someone holding `held` may give or take away `change`, with
/// the roles and groups there are: only [`GRANT_PRIVILEGED`] touches the
/// [`PRIVILEGED`] roles and the groups giving one, and nobody gives or
/// takes away a role or a group carrying a permission they haven't got
/// themselves (no climbing). [`MEMBER`]'s permissions count as carried
/// with [`WAIVED`], as [`permissions`] gives them. A role or a group that
/// isn't there carries nothing.
pub fn may_change(
    held: &Permissions,
    roles: &[Role],
    groups: &[Group],
    change: Change<'_>,
) -> std::result::Result<(), Refusal> {
    let role_names: Vec<&str> = match change {
        Change::Role(role) => vec![role],
        Change::Group(group) => groups
            .iter()
            .filter(|g| g.name == group)
            .flat_map(|g| g.roles.iter().map(String::as_str))
            .collect(),
    };
    let privileged =
        role_names.iter().any(|r| PRIVILEGED.contains(r)) || matches!(change, Change::Group(STAFF));
    if privileged && !held.contains(GRANT_PRIVILEGED) {
        return Err(Refusal::Privileged);
    }
    let permissions_of = |name: &str| -> Vec<String> {
        roles
            .iter()
            .filter(|r| r.name == name)
            .flat_map(|r| r.permissions.iter().cloned())
            .collect()
    };
    let mut carried: Permissions = role_names.iter().flat_map(|r| permissions_of(r)).collect();
    if carried.contains(WAIVED) {
        carried.extend(permissions_of(MEMBER));
    }
    match carried.into_iter().find(|p| !held.contains(p)) {
        Some(permission) => Err(Refusal::Climbing { permission }),
        None => Ok(()),
    }
}

/// Everything the user's current roles and groups give, in one query on
/// the user's instance, and [`MEMBER`]'s permissions with [`WAIVED`]. A
/// user with no grant gets an empty set.
pub async fn permissions(pool: &PgPool, user_id: &Uuid) -> Result<Permissions> {
    let held: Vec<String> = sqlx::query_scalar(
        "WITH held AS (
             SELECT unnest(r.permissions) AS permission
               FROM user_roles ur JOIN roles r ON r.name = ur.role
              WHERE ur.user_id = $1 AND (ur.until IS NULL OR ur.until > now())
             UNION
             SELECT unnest(r.permissions)
               FROM group_members gm
               JOIN groups g ON g.name = gm.group_name
               JOIN roles r ON r.name = ANY (g.roles)
              WHERE gm.user_id = $1
         )
         SELECT permission FROM held
         UNION
         SELECT unnest(permissions) FROM roles
          WHERE name = $2 AND EXISTS (SELECT 1 FROM held WHERE permission = $3)",
    )
    .bind(user_id)
    .bind(MEMBER)
    .bind(WAIVED)
    .fetch_all(pool)
    .await?;
    Ok(held.into_iter().collect())
}

/// Which kind of membership a user has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MembershipState {
    /// [`MEMBER`] until a time, not paid for: the trial, or a grant with
    /// an end.
    Trial,
    /// [`MEMBER`] to the end of a paid period.
    Paid,
    /// [`MEMBER`] with no end: [`WAIVED`], a group giving it, or a grant
    /// with no end.
    Waived,
    /// No [`MEMBER`].
    None,
}

/// A user's membership: what `GET /account` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipStatus {
    pub state: MembershipState,
    /// When it ends (`Trial`, `Paid`) or ended (`None`, if it ever began).
    pub until: Option<DateTime<Utc>>,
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
    /// [`MEMBER`], held with no end because the user holds [`WAIVED`].
    Waived,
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
            Reason::Waived => write!(f, "{MEMBER} through {WAIVED}"),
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
        if held.contains_key(WAIVED)
            && let Some(member) = role(MEMBER)
        {
            for permission in &member.permissions {
                held.entry(permission.clone())
                    .or_default()
                    .insert(Reason::Waived);
            }
        }
        held
    }

    /// The user's membership at `now`.
    pub fn membership(&self, now: DateTime<Utc>) -> MembershipStatus {
        let status = |state, until| MembershipStatus { state, until };
        if self.permissions(now).contains_key(WAIVED) {
            return status(MembershipState::Waived, None);
        }
        let in_group = self.groups.iter().any(|m| {
            self.group_defs
                .iter()
                .any(|g| g.name == m.group_name && g.roles.iter().any(|r| r == MEMBER))
        });
        if in_group {
            return status(MembershipState::Waived, None);
        }
        let Some(grant) = self.roles.iter().find(|g| g.role == MEMBER) else {
            return status(MembershipState::None, None);
        };
        if !grant.current(now) {
            return status(MembershipState::None, grant.until);
        }
        let state = match grant.until {
            None => MembershipState::Waived,
            Some(_) if grant.granted_by.starts_with(BILLING) => MembershipState::Paid,
            Some(_) => MembershipState::Trial,
        };
        status(state, grant.until)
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
    // MEMBER always: WAIVED gives it, wherever WAIVED comes from.
    let mut role_names: BTreeSet<&str> = roles.iter().map(|r| r.role.as_str()).collect();
    role_names.insert(MEMBER);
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

/// Whether `change` would put [`WORK_RUN`] and one of the people's work
/// powers in `user_id`'s hands at once ([`run_apart`]), and why, as a
/// sentence: what [`grant_role`] and [`join_group`] refuse. A role or a
/// group that isn't there carries nothing.
pub async fn mixes_run(
    pool: &PgPool,
    user_id: &Uuid,
    change: Change<'_>,
) -> Result<Option<String>> {
    let defs = roles(pool).await?;
    let role_names: Vec<String> = match change {
        Change::Role(role) => vec![role.to_string()],
        Change::Group(group) => groups(pool)
            .await?
            .into_iter()
            .filter(|g| g.name == group)
            .flat_map(|g| g.roles)
            .collect(),
    };
    let mut after = permissions(pool, user_id).await?;
    after.extend(
        defs.into_iter()
            .filter(|r| role_names.contains(&r.name))
            .flat_map(|r| r.permissions),
    );
    Ok(run_apart(&after).map(|power| {
        format!(
            "With {change} they would hold {WORK_RUN} and {power} at once: whoever runs \
             work never approves, plans, answers or accepts it (ADR-0005)."
        )
    }))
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
    if let Some(why) = mixes_run(pool, user_id, Change::Role(role)).await? {
        bail!(why);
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

/// Hold `role` until at least `until`, from `granted_by`: what a paid
/// period does. A grant that ends later, or never, stays as it is; one
/// ending earlier (or within a minute after) moves to `until` and becomes
/// `granted_by`'s, so a trial paid for through its end turns paid. Whether
/// it changed.
pub async fn extend_role(
    pool: &PgPool,
    user_id: &Uuid,
    role: &str,
    until: DateTime<Utc>,
    granted_by: &str,
) -> Result<bool> {
    let done = sqlx::query(
        "INSERT INTO user_roles (user_id, role, until, granted_by, granted_at)
         VALUES ($1, $2, $3, $4, now())
         ON CONFLICT (user_id, role) DO UPDATE
            SET until = GREATEST(user_roles.until, EXCLUDED.until),
                granted_by = EXCLUDED.granted_by, granted_at = EXCLUDED.granted_at
          WHERE user_roles.until IS NOT NULL
            AND user_roles.until <= EXCLUDED.until + interval '1 minute'
            AND (user_roles.until <> GREATEST(user_roles.until, EXCLUDED.until)
                 OR user_roles.granted_by <> EXCLUDED.granted_by)",
    )
    .bind(user_id)
    .bind(role)
    .bind(until)
    .bind(granted_by)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Give `user_id` the trial: [`MEMBER`] for [`TRIAL_DAYS`] from `from`,
/// unless they hold it already in any way. Whether it was given.
pub async fn start_trial(pool: &PgPool, user_id: &Uuid, from: DateTime<Utc>) -> Result<bool> {
    // Whole seconds, as billing providers count: a paid period starting at
    // the trial's end then meets it exactly.
    let end = from + chrono::Duration::days(TRIAL_DAYS);
    let end = DateTime::from_timestamp(end.timestamp(), 0).unwrap_or(end);
    let done = sqlx::query(
        "INSERT INTO user_roles (user_id, role, until, granted_by, granted_at)
         VALUES ($1, $2, $3, $4, now())
         ON CONFLICT (user_id, role) DO NOTHING",
    )
    .bind(user_id)
    .bind(MEMBER)
    .bind(end)
    .bind(TRIAL)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// `user_id`'s membership now.
pub async fn membership(pool: &PgPool, user_id: &Uuid) -> Result<MembershipStatus> {
    Ok(grants(pool, user_id).await?.membership(Utc::now()))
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
    if let Some(why) = mixes_run(pool, user_id, Change::Group(group)).await? {
        bail!(why);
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
    fn the_staff_zone_is_permissions_there_are() {
        for p in STAFF_ONLY {
            assert!(permission(p).is_some(), "{p}");
        }
        assert!(staff_only("iam.manage"));
        assert!(!staff_only("hosts.list"));
    }

    #[test]
    fn staff_permissions_only_behind_a_touch() {
        let now = Utc::now();
        let held: Permissions = ["hosts.list", "iam.manage", "catalog.sync"]
            .into_iter()
            .map(String::from)
            .collect();
        let cut = behind_touch(held.clone(), None, now);
        assert_eq!(cut.into_iter().collect::<Vec<_>>(), ["hosts.list"]);
        let fresh = now - chrono::Duration::hours(TOUCH_HOURS - 1);
        assert_eq!(behind_touch(held.clone(), Some(fresh), now), held);
        let stale = now - chrono::Duration::hours(TOUCH_HOURS);
        assert!(!behind_touch(held.clone(), Some(stale), now).contains("iam.manage"));
        let ahead = now + chrono::Duration::hours(1);
        assert!(!touch_holds(Some(ahead), now), "a touch from the future");
    }

    fn held(permissions: &[&str]) -> Permissions {
        permissions.iter().map(|p| p.to_string()).collect()
    }

    /// The roles and groups as the migrations seed them.
    fn seeded() -> (Vec<Role>, Vec<Group>) {
        let staff = [
            "membership.waived",
            "login.forgejo",
            "catalog.sync",
            "iam.manage",
        ];
        let mut owner = staff.to_vec();
        owner.push(GRANT_PRIVILEGED);
        let roles = vec![
            role(MEMBER, &["hosts.list", "hosts.enroll"]),
            role(STAFF, &staff),
            role(OWNER, &owner),
        ];
        let groups = vec![Group {
            name: STAFF.into(),
            roles: vec![MEMBER.into(), STAFF.into()],
            description: String::new(),
        }];
        (roles, groups)
    }

    #[test]
    fn staff_cant_make_staff_or_owners() {
        let (roles, groups) = seeded();
        let staff = held(&[
            "membership.waived",
            "login.forgejo",
            "catalog.sync",
            "iam.manage",
            "hosts.list",
            "hosts.enroll",
        ]);
        for change in [
            Change::Role(STAFF),
            Change::Role(OWNER),
            Change::Group(STAFF),
        ] {
            assert_eq!(
                may_change(&staff, &roles, &groups, change),
                Err(Refusal::Privileged),
                "{change}"
            );
        }
        assert_eq!(
            may_change(&staff, &roles, &groups, Change::Role(MEMBER)),
            Ok(())
        );
    }

    #[test]
    fn owners_can() {
        let (roles, groups) = seeded();
        let mut owner = held(&["hosts.list", "hosts.enroll"]);
        owner.extend(roles[2].permissions.iter().cloned());
        for change in [
            Change::Role(STAFF),
            Change::Role(OWNER),
            Change::Group(STAFF),
            Change::Role(MEMBER),
        ] {
            assert_eq!(
                may_change(&owner, &roles, &groups, change),
                Ok(()),
                "{change}"
            );
        }
    }

    #[test]
    fn nobody_grants_more_than_they_hold() {
        let (roles, groups) = seeded();
        // Holding the power to grant isn't holding what's granted.
        let granter = held(&["iam.manage", GRANT_PRIVILEGED, "hosts.list"]);
        assert_eq!(
            may_change(&granter, &roles, &groups, Change::Role(MEMBER)),
            Err(Refusal::Climbing {
                permission: "hosts.enroll".into()
            })
        );
        assert_eq!(
            may_change(&granter, &roles, &groups, Change::Role(OWNER)),
            Err(Refusal::Climbing {
                permission: "catalog.sync".into()
            })
        );
        // membership.waived carries member's permissions too.
        let mut no_member = roles[1]
            .permissions
            .iter()
            .cloned()
            .collect::<Permissions>();
        no_member.insert(GRANT_PRIVILEGED.into());
        assert_eq!(
            may_change(&no_member, &roles, &groups, Change::Group(STAFF)),
            Err(Refusal::Climbing {
                permission: "hosts.enroll".into()
            })
        );
        // A role that isn't there carries nothing.
        assert_eq!(
            may_change(&held(&[]), &roles, &groups, Change::Role("emperor")),
            Ok(())
        );
    }

    fn work_roles() -> Vec<Role> {
        WORK_ROLES.iter().map(|(name, p)| role(name, p)).collect()
    }

    fn carried(role: &str) -> Permissions {
        let (_, p) = WORK_ROLES.iter().find(|(name, _)| *name == role).unwrap();
        held(p)
    }

    #[test]
    fn the_work_roles_carry_permissions_there_are() {
        for (name, permissions) in WORK_ROLES {
            for p in *permissions {
                assert!(permission(p).is_some(), "{name}: {p}");
            }
        }
        for p in WORK_PEOPLE.iter().chain([&WORK_RUN, &"work.read"]) {
            assert!(permission(p).is_some(), "{p}");
            assert!(!staff_only(p), "{p}");
        }
        // Every work permission is in some role, and only drive's runs.
        for p in PERMISSIONS.iter().filter(|p| p.name.starts_with("work.")) {
            let holders: Vec<&str> = WORK_ROLES
                .iter()
                .filter(|(_, ps)| ps.contains(&p.name))
                .map(|(name, _)| *name)
                .collect();
            assert!(!holders.is_empty(), "{}", p.name);
            if p.name == WORK_RUN {
                assert_eq!(holders, [WORK_AGENT]);
            }
        }
    }

    #[test]
    fn the_agent_role_cant_approve_answer_or_accept() {
        let agent = carried(WORK_AGENT);
        assert_eq!(agent, held(&["work.read", WORK_RUN]));
        for power in ["work.approve", "work.answer", "work.accept"] {
            assert!(!agent.contains(power), "{power}");
        }
        assert_eq!(run_apart(&agent), None);
        // Whatever it's given besides, run_apart says no.
        for role in [WORK_OWNER, WORK_REVIEWER] {
            let mut both = agent.clone();
            both.extend(carried(role));
            assert!(run_apart(&both).is_some(), "{role}");
        }
        // The people's roles don't run.
        assert_eq!(carried(WORK_OWNER), {
            let mut all = held(WORK_PEOPLE);
            all.insert("work.read".into());
            all
        });
        assert!(!carried(WORK_REVIEWER).contains("work.approve"));
        assert!(!carried(WORK_REVIEWER).contains("work.plan"));
    }

    #[test]
    fn nobody_hands_out_the_agent_role() {
        let roles = work_roles();
        // A work owner who manages IAM gives the people's roles...
        let mut granter = carried(WORK_OWNER);
        granter.insert("iam.manage".into());
        for role in [WORK_OWNER, WORK_REVIEWER] {
            assert_eq!(
                may_change(&granter, &roles, &[], Change::Role(role)),
                Ok(())
            );
        }
        // ...but not drive's: nobody holding work.run, nobody gives it.
        assert_eq!(
            may_change(&granter, &roles, &[], Change::Role(WORK_AGENT)),
            Err(Refusal::Climbing {
                permission: WORK_RUN.into()
            })
        );
        // And an owner without the work roles gives none of them.
        let (mut all, _) = seeded();
        let owner: Permissions = all[2].permissions.iter().cloned().collect();
        all.extend(roles);
        assert!(may_change(&owner, &all, &[], Change::Role(WORK_REVIEWER)).is_err());
    }

    #[test]
    fn the_address_is_the_one_the_edge_added() {
        assert_eq!(
            forwarded_for(Some("6.6.6.6, 198.51.100.7")),
            Some("198.51.100.7")
        );
        assert_eq!(forwarded_for(Some("198.51.100.7")), Some("198.51.100.7"));
        assert_eq!(forwarded_for(Some(" ")), None);
        assert_eq!(forwarded_for(None), None);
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
        assert_eq!(why.len(), 3);
        assert!(why[0].starts_with("trial until "), "{why:?}");
        assert_eq!(why[1], "member through staff");
        assert_eq!(why[2], "member through membership.waived");
        assert_eq!(
            held["membership.waived"]
                .iter()
                .map(Reason::to_string)
                .collect::<Vec<_>>(),
            ["staff through staff"]
        );
    }

    fn grant(role: &str, until: Option<DateTime<Utc>>, by: &str) -> RoleGrant {
        RoleGrant {
            role: role.into(),
            until,
            granted_by: by.into(),
            granted_at: Utc::now(),
        }
    }

    fn defs() -> Vec<Role> {
        vec![
            role(MEMBER, &["hosts.list", "hosts.enroll"]),
            role("staff", &[WAIVED]),
        ]
    }

    #[test]
    fn membership_says_trial_paid_waived_or_none() {
        let now = Utc::now();
        let later = now + chrono::Duration::days(3);
        let earlier = now - chrono::Duration::days(3);
        let direct = |until, by: &str| {
            Grants {
                roles: vec![grant(MEMBER, until, by)],
                role_defs: defs(),
                ..Grants::default()
            }
            .membership(now)
        };
        let status = |state, until| MembershipStatus { state, until };

        assert_eq!(
            Grants::default().membership(now),
            status(MembershipState::None, None)
        );
        assert_eq!(
            direct(Some(later), TRIAL),
            status(MembershipState::Trial, Some(later))
        );
        assert_eq!(
            direct(Some(later), "hamed (uz-agent-api iam)"),
            status(MembershipState::Trial, Some(later)),
            "a grant with an end isn't paid for"
        );
        assert_eq!(
            direct(Some(later), "billing:stripe"),
            status(MembershipState::Paid, Some(later))
        );
        assert_eq!(
            direct(Some(earlier), "billing:stripe"),
            status(MembershipState::None, Some(earlier)),
            "it says when it ran out"
        );
        assert_eq!(
            direct(None, "hamed (uz-agent-api iam)"),
            status(MembershipState::Waived, None)
        );

        // membership.waived, from wherever: member with no end.
        let waived = Grants {
            roles: vec![
                grant("staff", None, "test"),
                grant(MEMBER, Some(earlier), TRIAL),
            ],
            role_defs: defs(),
            ..Grants::default()
        };
        assert_eq!(
            waived.membership(now),
            status(MembershipState::Waived, None)
        );
        let held = waived.permissions(now);
        assert!(held.contains_key("hosts.enroll"), "{held:?}");
        assert_eq!(
            held["hosts.enroll"].iter().collect::<Vec<_>>(),
            [&Reason::Waived]
        );

        // A group giving member: no end either.
        let grouped = Grants {
            groups: vec![Membership {
                group_name: "members".into(),
                granted_by: "test".into(),
                granted_at: now,
            }],
            group_defs: vec![Group {
                name: "members".into(),
                roles: vec![MEMBER.into()],
                description: String::new(),
            }],
            role_defs: defs(),
            ..Grants::default()
        };
        assert_eq!(
            grouped.membership(now),
            status(MembershipState::Waived, None)
        );
    }
}
