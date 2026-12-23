// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-iam iam ...`: who has which roles and groups, and why, on IAM's
//! database straight, as `uz-agent-api iam` does on the API's. It is also
//! the way in before anyone holds `iam.manage`, and the way the first
//! owner is made: with no caller to weigh, it stands above the tiers the
//! management API keeps (`iam::may_change`, #206), so it's the bootstrap
//! and break-glass way, run only through `kubectl exec` into the iam pod.

use anyhow::{Context, Result, bail};
use chrono::{DateTime, NaiveDate, Utc};
use uuid::Uuid;

use super::accounts::normalize_email;
use super::store::Store;

pub const USAGE: &str = "       uz-iam iam show EMAIL
       uz-iam iam role [NAME]
       uz-iam iam group [NAME]
       uz-iam iam grant EMAIL role NAME [--until DATE]
       uz-iam iam grant EMAIL group NAME
       uz-iam iam revoke EMAIL role|group NAME
       uz-iam iam passkey EMAIL [remove ID]";

pub const HELP: &str = "  iam show          what an account holds: its groups, its roles and each
                    permission, with what gives it
  iam role, group   the roles and groups there are (they come with the code)
  iam grant         give an account a role (until DATE: YYYY-MM-DD, the
                    start of that day in UTC, or an RFC 3339 time) or put it
                    in a group
  iam revoke        take a role away, or take the account out of a group
  iam passkey       an account's passkeys, which staff powers need a touch
                    of; remove ID takes one away (a lost key, or one that
                    isn't theirs)
                  On the database these stand above the tiers: they make
                  the first owner and get back in. Through the management
                  API (uz iam) only an owner gives or takes away staff and
                  owner, and nobody gives more than they hold.";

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
    Passkeys(String),
    RemovePasskey {
        email: String,
        id: String,
    },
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
        ["passkey", email] => Command::Passkeys(owned(email)),
        ["passkey", email, "remove", id] => Command::RemovePasskey {
            email: owned(email),
            id: owned(id),
        },
        _ => bail!("usage:\n{USAGE}"),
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
pub fn operator() -> String {
    let who = ["USER", "LOGNAME"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.trim().is_empty()));
    let host = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty());
    match (who, host) {
        (Some(who), Some(host)) => format!("{who}@{host} (uz-iam iam)"),
        (None, Some(host)) => format!("{host} (uz-iam iam)"),
        (Some(who), None) => format!("{who} (uz-iam iam)"),
        (None, None) => "uz-iam iam".to_string(),
    }
}

async fn account(store: &Store, email: &str) -> Result<Uuid> {
    let email = normalize_email(email);
    match store.find_email_user(&email).await? {
        Some(user) => Ok(user.id),
        None => bail!("there is no account with the email {email}"),
    }
}

fn day(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M UTC").to_string()
}

/// Do `command`, and what to print.
pub async fn execute(store: &Store, command: &Command, operator: &str) -> Result<String> {
    let pool = &store.pool;
    match command {
        Command::Show(email) => show(store, email).await,
        Command::Roles(name) => {
            let roles: Vec<_> = iam::roles(pool)
                .await?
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
            let groups: Vec<_> = iam::groups(pool)
                .await?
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
            let id = account(store, email).await?;
            iam::grant_role(pool, &id, role, *until, operator).await?;
            let until = until
                .map(|t| format!(" until {}", day(t)))
                .unwrap_or_default();
            Ok(format!(
                "{email} holds role {role}{until}{}\n",
                above_tiers(store, iam::Change::Role(role)).await?
            ))
        }
        Command::JoinGroup { email, group } => {
            let id = account(store, email).await?;
            iam::join_group(pool, &id, group, operator).await?;
            Ok(format!(
                "{email} is in group {group}{}\n",
                above_tiers(store, iam::Change::Group(group)).await?
            ))
        }
        Command::RevokeRole { email, role } => {
            let id = account(store, email).await?;
            Ok(if iam::revoke_role(pool, &id, role).await? {
                format!("{email} no longer holds role {role}\n")
            } else {
                format!("{email} didn't hold role {role} directly\n")
            })
        }
        Command::Passkeys(email) => {
            let id = account(store, email).await?;
            let keys = store.passkeys(&id).await?;
            if keys.is_empty() {
                return Ok(format!("{email} has no passkey\n"));
            }
            Ok(keys
                .iter()
                .map(|k| {
                    let used = k
                        .last_used_at
                        .map(|t| format!(", last touched {}", day(t)))
                        .unwrap_or_default();
                    format!("{} {:?}, added {}{used}\n", k.id, k.name, day(k.created_at))
                })
                .collect())
        }
        Command::RemovePasskey { email, id: key } => {
            let id = account(store, email).await?;
            if !store.remove_passkey(&id, key).await? {
                bail!("{email} has no passkey {key}");
            }
            tracing::info!(target: iam::AUDIT, who = operator, user = %id, passkey = %key, "passkey removed");
            Ok(format!("{email} no longer has passkey {key}\n"))
        }
        Command::LeaveGroup { email, group } => {
            let id = account(store, email).await?;
            Ok(if iam::leave_group(pool, &id, group).await? {
                format!("{email} is no longer in group {group}\n")
            } else {
                format!("{email} wasn't in group {group}\n")
            })
        }
    }
}

/// What to say after `change`, made on the database: when it's one only
/// an owner makes through the management API, that this was the
/// break-glass way.
async fn above_tiers(store: &Store, change: iam::Change<'_>) -> Result<&'static str> {
    let pool = &store.pool;
    let (roles, groups) = (iam::roles(pool).await?, iam::groups(pool).await?);
    // Weighed for someone holding nothing, a privileged change is the
    // first refusal.
    let privileged = iam::may_change(&iam::Permissions::new(), &roles, &groups, change)
        == Err(iam::Refusal::Privileged);
    Ok(if privileged {
        " (on the database, the break-glass way: through uz iam only an owner gives it)"
    } else {
        ""
    })
}

/// What an account holds, and why.
async fn show(store: &Store, email: &str) -> Result<String> {
    let id = account(store, email).await?;
    let grants = iam::grants(&store.pool, &id).await?;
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
        assert!(parse(&["grant", "a@b.c", "staff"]).is_err());
        assert_eq!(
            parse(&["passkey", "a@b.c", "remove", "k1"]).unwrap(),
            Command::RemovePasskey {
                email: "a@b.c".into(),
                id: "k1".into(),
            }
        );
    }
}
