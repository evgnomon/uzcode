// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-agent-api iam ...`: who has which roles and groups, and why, without
//! the console. It works on the databases straight, as `migrate` does, so it
//! is also the way in before anyone holds `iam.manage`.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, NaiveDate, Utc};
use uuid::Uuid;

use crate::accounts::normalize_email;
use crate::config::Settings;
use crate::db::Db;
use crate::schema;
use crate::store::Store;

pub const USAGE: &str = "       uz-agent-api iam show EMAIL
       uz-agent-api iam role [NAME]
       uz-agent-api iam group [NAME]
       uz-agent-api iam grant EMAIL role NAME [--until DATE]
       uz-agent-api iam grant EMAIL group NAME
       uz-agent-api iam revoke EMAIL role|group NAME";

pub const HELP: &str = "  iam show          what an account holds: its groups, its roles and each
                    permission, with what gives it
  iam role, group   the roles and groups there are (they come with the code)
  iam grant         give an account a role (until DATE: YYYY-MM-DD, the
                    start of that day in UTC, or an RFC 3339 time) or put it
                    in a group
  iam revoke        take a role away, or take the account out of a group";

/// Run `uz-agent-api iam ARGS...`.
pub async fn run(settings: &Settings, args: &[&str]) -> Result<()> {
    let command = parse(args)?;
    let db = Arc::new(Db::connect(settings).await?);
    let store = Store::new(db.clone());
    let out = execute(&store, &command, &operator()).await;
    db.close().await;
    print!("{}", out?);
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Show(String),
    Roles(Option<String>),
    Groups(Option<String>),
    GrantRole {
        email: String,
        role: String,
        until: Option<DateTime<Utc>>,
    },
    JoinGroup {
        email: String,
        group: String,
    },
    RevokeRole {
        email: String,
        role: String,
    },
    LeaveGroup {
        email: String,
        group: String,
    },
}

fn usage() -> anyhow::Error {
    anyhow::anyhow!("usage:\n{USAGE}")
}

pub fn parse(args: &[&str]) -> Result<Command> {
    let owned = |s: &str| s.to_string();
    Ok(match args {
        ["show", email] => Command::Show(owned(email)),
        ["role"] => Command::Roles(None),
        ["role", name] => Command::Roles(Some(owned(name))),
        ["group"] => Command::Groups(None),
        ["group", name] => Command::Groups(Some(owned(name))),
        ["grant", email, "role", role] => Command::GrantRole {
            email: owned(email),
            role: owned(role),
            until: None,
        },
        ["grant", email, "role", role, "--until", until] => Command::GrantRole {
            email: owned(email),
            role: owned(role),
            until: Some(parse_until(until)?),
        },
        ["grant", email, "group", group] => Command::JoinGroup {
            email: owned(email),
            group: owned(group),
        },
        ["revoke", email, "role", role] => Command::RevokeRole {
            email: owned(email),
            role: owned(role),
        },
        ["revoke", email, "group", group] => Command::LeaveGroup {
            email: owned(email),
            group: owned(group),
        },
        _ => return Err(usage()),
    })
}

fn parse_until(text: &str) -> Result<DateTime<Utc>> {
    if let Ok(date) = NaiveDate::parse_from_str(text, "%Y-%m-%d") {
        return Ok(date.and_hms_opt(0, 0, 0).unwrap().and_utc());
    }
    DateTime::parse_from_rfc3339(text)
        .map(|t| t.with_timezone(&Utc))
        .with_context(|| format!("--until {text:?}: give YYYY-MM-DD or an RFC 3339 time"))
}

/// Who a grant made here says gave it: whoever runs the command, where.
fn operator() -> String {
    let who = ["USER", "LOGNAME"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.trim().is_empty()));
    let host = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty());
    match (who, host) {
        (Some(who), Some(host)) => format!("{who}@{host} (uz-agent-api iam)"),
        (None, Some(host)) => format!("{host} (uz-agent-api iam)"),
        (Some(who), None) => format!("{who} (uz-agent-api iam)"),
        (None, None) => "uz-agent-api iam".to_string(),
    }
}

/// The account with `email`, and the pool of its instance.
async fn account(store: &Store, email: &str) -> Result<(Uuid, sqlx::PgPool)> {
    let email = normalize_email(email);
    let Some(user) = store.find_email_user(&email).await? else {
        bail!("there is no account with the email {email}");
    };
    let pool = store.pool_for_user(&user.id).await?;
    Ok((user.id, pool))
}

fn day(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M UTC").to_string()
}

/// Do `command`, and what to print.
pub async fn execute(store: &Store, command: &Command, operator: &str) -> Result<String> {
    match command {
        Command::Show(email) => show(store, email).await,
        Command::Roles(name) => {
            let pool = store.pool_for_table(schema::ROLES).await?;
            let roles = iam::roles(&pool).await?;
            let roles: Vec<_> = roles
                .into_iter()
                .filter(|r| name.as_ref().is_none_or(|n| *n == r.name))
                .collect();
            if let (Some(name), true) = (name, roles.is_empty()) {
                bail!("there is no role {name:?}");
            }
            let mut out = String::new();
            for role in roles {
                out += &format!("{}: {}\n", role.name, role.description);
                for permission in &role.permissions {
                    let opens = iam::permission(permission).map_or("?", |p| p.opens);
                    out += &format!("  {permission:<22} {opens}\n");
                }
            }
            Ok(out)
        }
        Command::Groups(name) => {
            let pool = store.pool_for_table(schema::GROUPS).await?;
            let groups = iam::groups(&pool).await?;
            let groups: Vec<_> = groups
                .into_iter()
                .filter(|g| name.as_ref().is_none_or(|n| *n == g.name))
                .collect();
            if let (Some(name), true) = (name, groups.is_empty()) {
                bail!("there is no group {name:?}");
            }
            Ok(groups
                .iter()
                .map(|g| {
                    format!(
                        "{}: {}\n  roles {}\n",
                        g.name,
                        g.description,
                        g.roles.join(", ")
                    )
                })
                .collect())
        }
        Command::GrantRole { email, role, until } => {
            let (id, pool) = account(store, email).await?;
            iam::grant_role(&pool, &id, role, *until, operator).await?;
            let until = until
                .map(|t| format!(" until {}", day(t)))
                .unwrap_or_default();
            Ok(format!("{email} holds role {role}{until}\n"))
        }
        Command::JoinGroup { email, group } => {
            let (id, pool) = account(store, email).await?;
            iam::join_group(&pool, &id, group, operator).await?;
            Ok(format!("{email} is in group {group}\n"))
        }
        Command::RevokeRole { email, role } => {
            let (id, pool) = account(store, email).await?;
            Ok(if iam::revoke_role(&pool, &id, role).await? {
                format!("{email} no longer holds role {role}\n")
            } else {
                format!("{email} didn't hold role {role} directly\n")
            })
        }
        Command::LeaveGroup { email, group } => {
            let (id, pool) = account(store, email).await?;
            Ok(if iam::leave_group(&pool, &id, group).await? {
                format!("{email} is no longer in group {group}\n")
            } else {
                format!("{email} wasn't in group {group}\n")
            })
        }
    }
}

/// What an account holds, and why.
async fn show(store: &Store, email: &str) -> Result<String> {
    let (id, pool) = account(store, email).await?;
    let grants = iam::grants(&pool, &id).await?;
    let now = Utc::now();
    let mut out = format!("{} (user {id})\n", normalize_email(email));

    if grants.groups.is_empty() {
        out += "groups: none\n";
    } else {
        out += "groups:\n";
        for m in &grants.groups {
            let roles = grants
                .group_defs
                .iter()
                .find(|g| g.name == m.group_name)
                .map(|g| g.roles.join(", "))
                .unwrap_or_default();
            out += &format!(
                "  {} (roles {roles}), given {} by {}\n",
                m.group_name,
                day(m.granted_at),
                m.granted_by
            );
        }
    }

    if grants.roles.is_empty() {
        out += "roles held directly: none\n";
    } else {
        out += "roles held directly:\n";
        for r in &grants.roles {
            let end = match r.until {
                None => String::new(),
                Some(t) if r.current(now) => format!(" until {}", day(t)),
                Some(t) => format!(" (ended {})", day(t)),
            };
            out += &format!(
                "  {}{end}, given {} by {}\n",
                r.role,
                day(r.granted_at),
                r.granted_by
            );
        }
    }

    let held = grants.permissions(now);
    if held.is_empty() {
        out += "permissions: none\n";
    } else {
        out += "permissions:\n";
        for (permission, reasons) in &held {
            let why: Vec<String> = reasons.iter().map(ToString::to_string).collect();
            out += &format!("  {permission:<22} {}\n", why.join("; "));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;

    #[test]
    fn commands_parse() {
        assert_eq!(
            parse(&["show", "a@b.c"]).unwrap(),
            Command::Show("a@b.c".into())
        );
        assert_eq!(parse(&["role"]).unwrap(), Command::Roles(None));
        assert_eq!(
            parse(&["grant", "a@b.c", "role", "member", "--until", "2027-01-31"]).unwrap(),
            Command::GrantRole {
                email: "a@b.c".into(),
                role: "member".into(),
                until: Some("2027-01-31T00:00:00Z".parse().unwrap()),
            }
        );
        assert_eq!(
            parse(&["revoke", "a@b.c", "group", "staff"]).unwrap(),
            Command::LeaveGroup {
                email: "a@b.c".into(),
                group: "staff".into()
            }
        );
        assert!(parse(&["grant", "a@b.c", "staff"]).is_err());
        assert!(parse(&["grant", "a@b.c", "role", "member", "--until", "soon"]).is_err());
    }

    /// Every permission a seeded role names is one lib/iam knows.
    #[tokio::test]
    async fn the_seeded_roles_name_known_permissions() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let pool = t.app.store.pool_for_table(schema::ROLES).await.unwrap();
        let roles = iam::roles(&pool).await.unwrap();
        let names: Vec<&str> = roles.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["member", "staff"]);
        for role in &roles {
            for p in &role.permissions {
                assert!(iam::permission(p).is_some(), "{}: {p}", role.name);
            }
        }
        let member = &roles[0].permissions;
        for left_out in [
            "catalog.sync",
            "login.forgejo",
            "iam.manage",
            "membership.waived",
        ] {
            assert!(
                !member.iter().any(|p| p == left_out),
                "member has {left_out}"
            );
        }
        let groups = iam::groups(&pool).await.unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "staff");
        assert_eq!(groups[0].roles, ["member", "staff"]);
    }

    #[tokio::test]
    async fn a_new_account_holds_nothing_and_staff_holds_member_and_waived() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let new = testing::user(store, "new@example.com").await;
        let hamed = testing::user(store, "hamed.ghasemzadeh@clusterlean.com").await;

        let out = execute(store, &Command::Show("new@example.com".into()), "test")
            .await
            .unwrap();
        assert!(out.contains("groups: none"), "{out}");
        assert!(out.contains("roles held directly: none"), "{out}");
        assert!(out.contains("permissions: none"), "{out}");
        let pool = store.pool_for_user(&new).await.unwrap();
        assert!(iam::permissions(&pool, &new).await.unwrap().is_empty());

        let join = Command::JoinGroup {
            email: "Hamed.Ghasemzadeh@clusterlean.com".into(),
            group: "staff".into(),
        };
        execute(store, &join, "test").await.unwrap();
        execute(store, &join, "test").await.unwrap();
        let out = execute(
            store,
            &Command::Show("hamed.ghasemzadeh@clusterlean.com".into()),
            "test",
        )
        .await
        .unwrap();
        assert!(out.contains("staff (roles member, staff)"), "{out}");
        assert!(out.contains("by test"), "{out}");
        let line = |p: &str| {
            out.lines()
                .find(|l| l.trim_start().starts_with(&format!("{p} ")))
                .unwrap_or_else(|| panic!("no {p} in {out}"))
                .to_string()
        };
        assert!(
            line("hosts.enroll")
                .ends_with("member through staff; member through membership.waived"),
            "{out}"
        );
        assert!(
            line("membership.waived").ends_with("staff through staff"),
            "{out}"
        );

        let pool = store.pool_for_user(&hamed).await.unwrap();
        let held = iam::permissions(&pool, &hamed).await.unwrap();
        assert!(held.contains("membership.waived"));
        assert!(held.contains("hosts.enroll"));
        let grants = iam::grants(&pool, &hamed).await.unwrap();
        let explained: iam::Permissions = grants.permissions(Utc::now()).into_keys().collect();
        assert_eq!(held, explained, "the one query and iam show agree");

        // Still nothing for the other account.
        let pool = store.pool_for_user(&new).await.unwrap();
        assert!(iam::permissions(&pool, &new).await.unwrap().is_empty());

        let leave = Command::LeaveGroup {
            email: "hamed.ghasemzadeh@clusterlean.com".into(),
            group: "staff".into(),
        };
        let out = execute(store, &leave, "test").await.unwrap();
        assert!(out.contains("no longer in group staff"), "{out}");
        let pool = store.pool_for_user(&hamed).await.unwrap();
        assert!(iam::permissions(&pool, &hamed).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_role_runs_out_at_its_until() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let id = testing::user(store, "trial@example.com").await;
        let pool = store.pool_for_user(&id).await.unwrap();
        let grant = |until: DateTime<Utc>| Command::GrantRole {
            email: "trial@example.com".into(),
            role: "member".into(),
            until: Some(until),
        };

        execute(
            store,
            &grant(Utc::now() + chrono::Duration::days(7)),
            "test",
        )
        .await
        .unwrap();
        let held = iam::permissions(&pool, &id).await.unwrap();
        assert!(held.contains("hosts.enroll"));
        assert!(!held.contains("membership.waived"));

        execute(
            store,
            &grant(Utc::now() - chrono::Duration::days(1)),
            "test",
        )
        .await
        .unwrap();
        assert!(iam::permissions(&pool, &id).await.unwrap().is_empty());
        let out = execute(store, &Command::Show("trial@example.com".into()), "test")
            .await
            .unwrap();
        assert!(out.contains("member (ended"), "{out}");
        assert!(out.contains("permissions: none"), "{out}");

        let err = execute(
            store,
            &Command::GrantRole {
                email: "trial@example.com".into(),
                role: "admin".into(),
                until: None,
            },
            "test",
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("no role \"admin\""), "{err}");
        let err = execute(store, &Command::Show("nobody@example.com".into()), "test")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no account"), "{err}");
    }
}
