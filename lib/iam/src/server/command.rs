// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-iam iam ...`: who has which roles and groups, and why, on IAM's
//! database straight, as `uz-agent-api iam` does on the API's. It is also
//! the way in before anyone holds `iam.manage`, and the way the first
//! owner is made: with no caller to weigh, it stands above the tiers the
//! management API keeps (`iam::may_change`, #206), so it's the bootstrap
//! and break-glass way, run only through `kubectl exec` into the iam pod.
//! Every change it makes, or tries, is in the audit log all the same
//! (`break_glass`, #207), and an alert.

use anyhow::{Context, Result, bail};
use chrono::{DateTime, NaiveDate, Utc};
use uuid::Uuid;

use super::accounts::normalize_email;
use super::authenticator::ALLOW_RESET_MINUTES;
use super::store::Store;

pub const USAGE: &str = "       uz-iam iam show EMAIL
       uz-iam iam role [NAME]
       uz-iam iam group [NAME]
       uz-iam iam grant EMAIL role NAME [--until DATE]
       uz-iam iam grant EMAIL group NAME
       uz-iam iam revoke EMAIL role|group NAME
       uz-iam iam passkey EMAIL [remove ID]
       uz-iam iam app EMAIL [remove | allow-reset]";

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
  iam app           whether an account has its authenticator app, and how
                    many recovery codes are left; remove takes both away,
                    for someone who lost both: their next login takes the
                    password and a mailed code, and sets up a new one.
                    allow-reset lets an account with staff powers and no
                    app set a new password with a mailed code alone, once,
                    within the hour. Be sure who's asking: either makes
                    their mailbox worth more for a while
                  On the database these stand above the tiers: they make
                  the first owner and get back in, and each change is in
                  the audit log and raises an alert. Through the management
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
    App(String),
    RemoveApp(String),
    AllowReset(String),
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
        ["app", email] => Command::App(owned(email)),
        ["app", email, "remove"] => Command::RemoveApp(owned(email)),
        ["app", email, "allow-reset"] => Command::AllowReset(owned(email)),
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

/// Who a change made here says made it, in `granted_by` and the audit log:
/// this way in, the OS user running it and the pod (the host) it runs in.
pub fn operator() -> String {
    let user = ["USER", "LOGNAME"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.trim().is_empty()))
        .or_else(|| uid().map(|uid| format!("uid {uid}")));
    operator_of(user.as_deref(), pod().as_deref())
}

/// The pod (the host) this runs in.
pub fn pod() -> Option<String> {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
}

fn operator_of(user: Option<&str>, pod: Option<&str>) -> String {
    let mut who = "uz-iam (kubectl exec)".to_string();
    if let Some(user) = user {
        who += &format!(" as {user}");
    }
    if let Some(pod) = pod {
        who += &format!(" in pod {pod}");
    }
    who
}

/// The real user id of this process, from /proc (a container's user often
/// has no name).
fn uid() -> Option<u32> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

impl Command {
    /// What a command changes, as the audit log says it, and on whose
    /// account; `None` for one that only reads.
    fn change(&self) -> Option<(String, &str)> {
        Some(match self {
            Command::GrantRole { email, role, until } => {
                let until = until
                    .map(|t| format!(" until {}", day(t)))
                    .unwrap_or_default();
                (format!("grant role {role}{until}"), email)
            }
            Command::JoinGroup { email, group } => (format!("grant group {group}"), email),
            Command::RevokeRole { email, role } => (format!("revoke role {role}"), email),
            Command::LeaveGroup { email, group } => (format!("revoke group {group}"), email),
            Command::RemovePasskey { email, id } => (format!("remove passkey {id}"), email),
            Command::RemoveApp(email) => ("remove authenticator app".into(), email),
            Command::AllowReset(email) => {
                ("allow a reset without an authenticator app".into(), email)
            }
            Command::Show(_)
            | Command::Roles(_)
            | Command::Groups(_)
            | Command::Passkeys(_)
            | Command::App(_) => {
                return None;
            }
        })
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

/// Do `command`, and what to print. Each change, made or refused, goes in
/// the break-glass trace first thing after (`break_glass`), so it's in
/// the audit log like the management API's.
pub async fn execute(store: &Store, command: &Command, operator: &str) -> Result<String> {
    let Some((what, email)) = command.change() else {
        return run(store, command, operator).await;
    };
    let done = run(store, command, operator).await;
    let outcome = match &done {
        Ok(out) => out.trim().to_string(),
        Err(err) => format!("failed: {err:#}"),
    };
    let email = normalize_email(email);
    let user = store
        .find_email_user(&email)
        .await
        .ok()
        .flatten()
        .map(|u| u.id);
    super::break_glass::record(&store.pool, operator, &what, &email, user, &outcome)
        .await
        .context(match done {
            Ok(_) => "the change is made, but it isn't in the audit log",
            Err(_) => "it didn't go, and that isn't in the audit log",
        })?;
    done
}

async fn run(store: &Store, command: &Command, operator: &str) -> Result<String> {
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
            Ok(format!("{email} no longer has passkey {key}\n"))
        }
        Command::App(email) => {
            let id = account(store, email).await?;
            Ok(format!("{email} {}\n", app_line(store, &id).await?))
        }
        Command::RemoveApp(email) => {
            let id = account(store, email).await?;
            if !store.remove_authenticator(&id).await? {
                bail!("{email} has no authenticator app");
            }
            Ok(format!(
                "{email} no longer has an authenticator app or recovery codes\n"
            ))
        }
        Command::AllowReset(email) => {
            let id = account(store, email).await?;
            if store.authenticator(&id).await?.is_some() {
                bail!(
                    "{email} has an authenticator app, which a reset takes a code of; if it's \
                     lost, remove it first"
                );
            }
            let until = Utc::now() + chrono::Duration::minutes(ALLOW_RESET_MINUTES);
            store.allow_reset(&id, until).await?;
            Ok(format!(
                "{email} may set a new password with a mailed code alone, once, until {}\n",
                day(until)
            ))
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

/// Whether the account has its authenticator app, in words.
async fn app_line(store: &Store, id: &Uuid) -> Result<String> {
    Ok(match store.authenticator(id).await? {
        None => "has no authenticator app".into(),
        Some(app) => format!(
            "has an authenticator app, set up {}, and {} recovery codes left",
            day(app.set_up_at),
            app.recovery_codes_left
        ),
    })
}

/// What an account holds, and why.
async fn show(store: &Store, email: &str) -> Result<String> {
    let id = account(store, email).await?;
    let grants = iam::grants(&store.pool, &id).await?;
    let now = Utc::now();
    let mut out = format!("{} (user {id})\n", normalize_email(email));
    out += &format!("{}\n", app_line(store, &id).await?);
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
    let trace = super::break_glass::of_user(&store.pool, &id).await?;
    if !trace.is_empty() {
        out += "changed on the database (break-glass):\n";
        for e in &trace {
            out += &format!("  {} {}, by {}: {}\n", day(e.at), e.what, e.who, e.outcome);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_operator_says_the_way_the_user_and_the_pod() {
        assert_eq!(
            operator_of(Some("uid 65532"), Some("iam-7d9f-x2")),
            "uz-iam (kubectl exec) as uid 65532 in pod iam-7d9f-x2"
        );
        assert_eq!(operator_of(None, None), "uz-iam (kubectl exec)");
        assert!(uid().is_some());
    }

    #[test]
    fn only_changes_go_in_the_trace() {
        let grant = parse(&["grant", "a@b.c", "role", "owner"]).unwrap();
        assert_eq!(grant.change(), Some(("grant role owner".into(), "a@b.c")));
        let remove = parse(&["passkey", "a@b.c", "remove", "k1"]).unwrap();
        assert_eq!(remove.change(), Some(("remove passkey k1".into(), "a@b.c")));
        assert_eq!(parse(&["show", "a@b.c"]).unwrap().change(), None);
        assert_eq!(parse(&["passkey", "a@b.c"]).unwrap().change(), None);
        for (how, what) in [
            ("remove", "remove authenticator app"),
            ("allow-reset", "allow a reset without an authenticator app"),
        ] {
            let change = parse(&["app", "a@b.c", how]).unwrap();
            assert_eq!(change.change(), Some((what.into(), "a@b.c")));
        }
        assert_eq!(parse(&["app", "a@b.c"]).unwrap().change(), None);
        assert!(parse(&["app", "a@b.c", "off"]).is_err());
    }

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
