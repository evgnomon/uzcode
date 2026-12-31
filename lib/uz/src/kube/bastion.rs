// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz bastion replace` (ADR-0002, #127): a new bastion on the same
//! address, made from your machine with no cluster at all, for the day the
//! cluster is what's broken. The autoscaler does the same while it's well
//! (#111); here the steps are:
//!
//! 1. the old server is set aside: its labels say it's kept
//!    ([`KEPT_LABEL`]) and no longer that it's a server of the group. The
//!    autoscaler leaves a bastion that isn't its group's alone, and
//!    everything else of the group with it, so it touches neither server;
//! 2. a new one is made, with the keys from the vault;
//! 3. once it answers a WireGuard handshake at its own address, the
//!    Floating IP moves to it;
//! 4. once it answers there, through this machine's own tunnel and with the
//!    SSH host keys from the vault, the old one is powered off, and kept.
//!
//! When the new one doesn't come up, or doesn't answer on the Floating IP,
//! the address goes back to the old one ([`back`]), which ran all along.
//! [`remove_old`] is a step of its own, a day later at the earliest.
//!
//! What happens to servers is behind [`Hands`], so the order is tested
//! without any.

use crate::kube::groups::{SERVER_CLUSTER_LABEL, SERVER_GROUP_LABEL, SERVER_TEMPLATE_LABEL};
use crate::kube::join;
use anyhow::{Context, Result, anyhow, bail};
use cloud::{Labels, Server};

/// On a bastion that was replaced and is kept: the group it was of.
pub const KEPT_LABEL: &str = "uzcode-kept-bastion";
/// Its cluster and template, to give back when the address goes back to it.
const KEPT_CLUSTER_LABEL: &str = "uzcode-kept-cluster";
const KEPT_TEMPLATE_LABEL: &str = "uzcode-kept-template";
/// When it was powered off, in seconds since the epoch.
pub const OFF_AT_LABEL: &str = "uzcode-off-at";

/// How long a replaced bastion is kept, powered off, at least: long enough
/// for every machine of yours to have come by the new one.
pub const KEEP_SECS: i64 = 24 * 60 * 60;

/// The label a kept bastion has its group's under.
const MOVED: [(&str, &str); 3] = [
    (SERVER_GROUP_LABEL, KEPT_LABEL),
    (SERVER_CLUSTER_LABEL, KEPT_CLUSTER_LABEL),
    (SERVER_TEMPLATE_LABEL, KEPT_TEMPLATE_LABEL),
];

/// What the steps are done with: a provider, and this machine's way to the
/// bastion.
#[allow(async_fn_in_trait)]
pub trait Hands {
    fn say(&mut self, what: &str);
    /// The provider's servers.
    async fn servers(&mut self) -> Result<Vec<Server>>;
    /// The id of the server holding the bastion's Floating IP.
    async fn holder(&mut self) -> Result<Option<String>>;
    /// Give a server these labels in place of the ones it had.
    async fn label(&mut self, server: &Server, labels: &Labels) -> Result<()>;
    /// Make the new bastion, of the cluster with this id if it's known.
    async fn create(&mut self, name: &str, cluster: Option<&str>) -> Result<Server>;
    /// Wait until the server answers at its own address with the bastion's
    /// WireGuard key.
    async fn has_the_key(&mut self, server: &Server) -> Result<()>;
    /// Move the Floating IP to the server.
    async fn assign(&mut self, server: &Server) -> Result<()>;
    /// Wait until this machine reaches the server through its own tunnel,
    /// as it is, with the bastion's SSH host keys.
    async fn answers(&mut self, server: &Server) -> Result<()>;
    /// Power the server on or off, and wait until it is.
    async fn power(&mut self, server: &Server, on: bool) -> Result<()>;
    async fn delete(&mut self, server: &Server) -> Result<()>;
    /// Seconds since the epoch.
    fn now(&self) -> i64;
}

pub fn is_off(server: &Server) -> bool {
    matches!(server.status.as_str(), "off" | "stopped")
}

/// The labels of `server` once it's set aside: nothing says it's a server
/// of the group any more, and what did is kept for the way back.
fn set_aside(server: &Server, group: &str) -> Labels {
    let mut labels = server.labels.clone();
    for (own, kept) in MOVED {
        if let Some(value) = labels.remove(own) {
            labels.insert(kept.into(), value);
        }
    }
    labels.insert(KEPT_LABEL.into(), group.into());
    labels
}

/// The labels of `server` before it was set aside. One that was never of
/// the group (made by hand) isn't now.
fn taken_back(server: &Server) -> Labels {
    let mut labels = server.labels.clone();
    labels.remove(OFF_AT_LABEL);
    let of_group = labels.contains_key(KEPT_CLUSTER_LABEL);
    for (own, kept) in MOVED {
        if let Some(value) = labels.remove(kept)
            && of_group
        {
            labels.insert(own.into(), value);
        }
    }
    labels
}

/// The bastions of a group as the provider has them.
pub struct Bastions {
    /// The server on the Floating IP.
    pub holder: Option<Server>,
    /// The one that was replaced and is kept.
    pub kept: Option<Server>,
    /// Servers of the group that are neither.
    pub others: Vec<Server>,
    /// The cluster they're of.
    pub cluster: Option<String>,
}

pub async fn look<H: Hands>(hands: &mut H, group: &str) -> Result<Bastions> {
    let servers = hands.servers().await?;
    let holder = match hands.holder().await? {
        Some(id) => Some(
            servers
                .iter()
                .find(|s| s.id == id)
                .cloned()
                .with_context(|| {
                    format!("the Floating IP is on server {id}, which isn't in the provider's list")
                })?,
        ),
        None => None,
    };
    let label = |s: &Server, key: &str| s.labels.get(key).cloned();
    let of = |s: &Server, key: &str| label(s, key).as_deref() == Some(group);
    let cluster_of =
        |s: &Server| label(s, SERVER_CLUSTER_LABEL).or_else(|| label(s, KEPT_CLUSTER_LABEL));
    // Another cluster in the same account may have a group of this name.
    let mut clusters: Vec<String> = servers
        .iter()
        .filter(|s| of(s, SERVER_GROUP_LABEL) || of(s, KEPT_LABEL))
        .filter_map(cluster_of)
        .collect();
    clusters.sort();
    clusters.dedup();
    let cluster = match holder.as_ref().and_then(cluster_of) {
        Some(cluster) => Some(cluster),
        None if clusters.len() > 1 => bail!(
            "{group} has servers of more than one cluster ({}), and the Floating IP is on none \
             of them",
            clusters.join(", ")
        ),
        None => clusters.pop(),
    };
    let ours = |s: &&Server| cluster_of(s).is_none() || cluster_of(s) == cluster;
    let mut kept: Vec<Server> = servers
        .iter()
        .filter(|s| of(s, KEPT_LABEL))
        .filter(ours)
        .cloned()
        .collect();
    if kept.len() > 1 {
        bail!(
            "more than one replaced bastion is kept: {}",
            names(&kept).join(", ")
        );
    }
    let others = servers
        .iter()
        .filter(|s| of(s, SERVER_GROUP_LABEL))
        .filter(ours)
        .filter(|s| holder.as_ref().is_none_or(|h| h.id != s.id))
        .cloned()
        .collect();
    Ok(Bastions {
        holder,
        kept: kept.pop(),
        others,
        cluster,
    })
}

fn names(servers: &[Server]) -> Vec<String> {
    servers.iter().map(|s| s.name.clone()).collect()
}

/// Why `group`'s bastion can't be replaced as things are, if it can't.
pub fn in_the_way(bastions: &Bastions) -> Option<String> {
    if let Some(kept) = &bastions.kept {
        return Some(format!(
            "{} is still kept from the last time: `uz bastion replace remove-old` removes it, \
             `uz bastion replace back` goes back to it",
            kept.name
        ));
    }
    (!bastions.others.is_empty()).then(|| {
        format!(
            "{} is there already and not on the Floating IP: the autoscaler is replacing the \
             bastion, or didn't get to finish; wait for it, or delete that server first",
            names(&bastions.others).join(", ")
        )
    })
}

/// Who holds the address now, and the server that was powered off, if there
/// was one, and when.
#[derive(Debug)]
pub struct Replaced {
    pub new: Server,
    pub old: Option<(Server, i64)>,
}

/// Set `server` aside, and make sure the provider did: the autoscaler
/// deletes a second server of the group within seconds.
async fn keep<H: Hands>(hands: &mut H, server: &Server, group: &str) -> Result<Server> {
    hands.label(server, &set_aside(server, group)).await?;
    let now = hands.servers().await?;
    let now = now
        .into_iter()
        .find(|s| s.id == server.id)
        .with_context(|| format!("{} is gone", server.name))?;
    if now.labels.contains_key(SERVER_GROUP_LABEL) || !now.labels.contains_key(KEPT_LABEL) {
        bail!(
            "{} still has the labels of its group, so the autoscaler wouldn't leave it alone",
            now.name
        );
    }
    Ok(now)
}

pub async fn replace<H: Hands>(hands: &mut H, group: &str) -> Result<Replaced> {
    let bastions = look(hands, group).await?;
    if let Some(why) = in_the_way(&bastions) {
        bail!("{why}");
    }
    let old = match &bastions.holder {
        None => None,
        Some(holder) => {
            hands.say(&format!(
                "setting {} aside: the autoscaler leaves it alone",
                holder.name
            ));
            match keep(hands, holder, group).await {
                Ok(kept) => Some(kept),
                Err(e) => {
                    let _ = hands.label(holder, &holder.labels).await;
                    return Err(e.context(format!("setting {} aside", holder.name)));
                }
            }
        }
    };
    let name = format!("{group}-{}", join::random_text(6)?);
    let new = match come_up(hands, &name, bastions.cluster.as_deref()).await {
        Ok(new) => new,
        Err(e) => {
            // The address never moved: the old one serves on.
            let undone = undo(hands, &name, old.as_ref()).await;
            return Err(also(e, undone, "nothing changed"));
        }
    };
    hands.say(&format!("moving the Floating IP to {}", new.name));
    let moved = match hands.assign(&new).await {
        Ok(()) => hands.answers(&new).await,
        Err(e) => Err(e),
    };
    let Some(old) = old else {
        return match moved {
            Ok(()) => Ok(Replaced { new, old: None }),
            Err(e) => Err(e.context(format!(
                "{} doesn't answer on the Floating IP, and there's no old bastion to go back to",
                new.name
            ))),
        };
    };
    if let Err(e) = moved {
        let e = e.context(format!("{} doesn't answer on the Floating IP", new.name));
        let undone = back(hands, group).await.map(|_| ());
        return Err(also(e, undone, &format!("it's on {} again", old.name)));
    }
    hands.say(&format!(
        "{} answers; powering {} off, and keeping it",
        new.name, old.name
    ));
    let off = match hands.power(&old, false).await {
        Ok(()) => hands.answers(&new).await,
        Err(e) => Err(e),
    };
    if let Err(e) = off {
        let e = e.context(format!("with {} powered off", old.name));
        let undone = back(hands, group).await.map(|_| ());
        return Err(also(e, undone, &format!("it's on {} again", old.name)));
    }
    let at = hands.now();
    let mut labels = old.labels.clone();
    labels.insert(OFF_AT_LABEL.into(), at.to_string());
    hands.label(&old, &labels).await.with_context(|| {
        format!(
            "{} serves and {} is off, but when ({at}) couldn't be written on it",
            new.name, old.name
        )
    })?;
    Ok(Replaced {
        new,
        old: Some((old, at)),
    })
}

async fn come_up<H: Hands>(hands: &mut H, name: &str, cluster: Option<&str>) -> Result<Server> {
    hands.say(&format!("making {name}"));
    let new = hands
        .create(name, cluster)
        .await
        .with_context(|| format!("making {name}"))?;
    hands.say(&format!("waiting for {name} to answer with its keys"));
    hands
        .has_the_key(&new)
        .await
        .with_context(|| format!("{name} didn't come up"))?;
    Ok(new)
}

/// Delete the new server `name`, if it was made at all, then make `old` a
/// server of its group again.
async fn undo<H: Hands>(hands: &mut H, name: &str, old: Option<&Server>) -> Result<()> {
    if let Some(new) = hands.servers().await?.iter().find(|s| s.name == name) {
        hands.say(&format!("deleting {name}"));
        hands.delete(new).await?;
    }
    match old {
        Some(old) => hands.label(old, &taken_back(old)).await,
        None => Ok(()),
    }
}

/// `error`, and how undoing went.
fn also(error: anyhow::Error, undone: Result<()>, fine: &str) -> anyhow::Error {
    match undone {
        Ok(()) => anyhow!("{error:#}; {fine}"),
        Err(e) => anyhow!("{error:#}; and undoing it failed: {e:#}"),
    }
}

/// Give the address back to the kept bastion and make it the group's again:
/// on its own (`uz bastion replace back`), and when the new one doesn't
/// answer. The new one goes, but only once the old one answers.
pub async fn back<H: Hands>(hands: &mut H, group: &str) -> Result<Server> {
    let bastions = look(hands, group).await?;
    let old = bastions
        .kept
        .context("no replaced bastion is kept: there is none to go back to")?;
    if is_off(&old) {
        hands.say(&format!("starting {}", old.name));
        hands.power(&old, true).await?;
    }
    if bastions.holder.as_ref().is_none_or(|h| h.id != old.id) {
        hands.say(&format!("moving the Floating IP back to {}", old.name));
        hands.assign(&old).await?;
    }
    hands.answers(&old).await.with_context(|| {
        format!(
            "the Floating IP is on {}, which doesn't answer there either; both servers are left \
             as they are",
            old.name
        )
    })?;
    let new = bastions
        .holder
        .into_iter()
        .filter(|h| h.id != old.id)
        .filter(|h| h.labels.get(SERVER_GROUP_LABEL).map(String::as_str) == Some(group));
    let mut gone = Ok(());
    for server in new.chain(bastions.others).filter(|s| s.id != old.id) {
        hands.say(&format!("deleting {}", server.name));
        if let Err(e) = hands.delete(&server).await {
            gone = Err(e.context(format!("deleting {}", server.name)));
        }
    }
    hands.label(&old, &taken_back(&old)).await?;
    gone?;
    Ok(old)
}

/// Why the kept bastion `old` can't be removed at `now`, if it can't.
pub fn too_soon(old: &Server, now: i64) -> Option<String> {
    let Some(at) = old
        .labels
        .get(OFF_AT_LABEL)
        .and_then(|t| t.parse::<i64>().ok())
    else {
        return Some(format!("nothing says when {} was powered off", old.name));
    };
    if !is_off(old) {
        return Some(format!("{} isn't off ({})", old.name, old.status));
    }
    let left = KEEP_SECS - (now - at);
    (left > 0).then(|| {
        format!(
            "{} was powered off less than a day ago; it may go in {}h{:02}m",
            old.name,
            left / 3600,
            left % 3600 / 60
        )
    })
}

/// Delete the kept bastion: a day after it was powered off at the earliest,
/// and only while the new one answers.
pub async fn remove_old<H: Hands>(hands: &mut H, group: &str) -> Result<Server> {
    let bastions = look(hands, group).await?;
    let old = bastions.kept.context("no replaced bastion is kept")?;
    if let Some(why) = too_soon(&old, hands.now()) {
        bail!("{why}");
    }
    let holder = bastions
        .holder
        .filter(|h| h.id != old.id)
        .with_context(|| format!("no other bastion than {} has the Floating IP", old.name))?;
    hands
        .answers(&holder)
        .await
        .with_context(|| format!("{} is the way back, so it stays", old.name))?;
    hands.delete(&old).await?;
    Ok(old)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    /// A provider with its servers and the Floating IP, and the steps done.
    #[derive(Default)]
    struct Fake {
        servers: Vec<Server>,
        holder: Option<String>,
        /// Steps that fail: `create`, `key`, `assign NAME`, `answers NAME`
        /// (how many times first go well, then it fails).
        fails: Vec<(String, usize)>,
        /// How many times the new bastion answers on the address.
        deaf_after: Option<usize>,
        done: Vec<String>,
        now: i64,
    }

    impl Fake {
        fn step(&mut self, step: String) -> Result<()> {
            for (what, fine) in &mut self.fails {
                if step.starts_with(what.as_str()) {
                    if *fine == 0 {
                        self.done.push(format!("{step}: fails"));
                        bail!("{step} fails");
                    }
                    *fine -= 1;
                }
            }
            self.done.push(step);
            Ok(())
        }
        fn at(&mut self, s: &Server) -> &mut Server {
            self.servers.iter_mut().find(|x| x.id == s.id).unwrap()
        }
        /// What the autoscaler would see to act on: a server of the group
        /// besides the holder, while the holder is the group's.
        fn in_danger(&self) -> bool {
            let of_group = |s: &&Server| s.labels.contains_key(SERVER_GROUP_LABEL);
            let holder = |s: &&Server| self.holder.as_ref() == Some(&s.id);
            self.servers.iter().filter(holder).any(|s| of_group(&s))
                && self
                    .servers
                    .iter()
                    .filter(|s| !holder(s))
                    .any(|s| of_group(&s))
        }
        fn new_name(&self) -> String {
            self.servers
                .iter()
                .map(|s| s.name.clone())
                .find(|n| n != "bastion-old")
                .unwrap_or_default()
        }
        /// The steps, the new server's name as NEW.
        fn steps(&self) -> Vec<String> {
            let new: Vec<&str> = self
                .done
                .iter()
                .filter_map(|d| d.strip_prefix("create "))
                .collect();
            self.done
                .iter()
                .map(|d| new.iter().fold(d.clone(), |d, n| d.replace(n, "NEW")))
                .collect()
        }
    }

    impl Hands for Fake {
        fn say(&mut self, _: &str) {}
        async fn servers(&mut self) -> Result<Vec<Server>> {
            assert!(
                !self.in_danger(),
                "the autoscaler would delete one: {:?}",
                self.done
            );
            Ok(self.servers.clone())
        }
        async fn holder(&mut self) -> Result<Option<String>> {
            Ok(self.holder.clone())
        }
        async fn label(&mut self, s: &Server, labels: &Labels) -> Result<()> {
            let what = match labels.contains_key(OFF_AT_LABEL) {
                true => "off-at",
                false if labels.contains_key(KEPT_LABEL) => "aside",
                false => "restore",
            };
            self.step(format!("{what} {}", s.name))?;
            self.at(s).labels = labels.clone();
            Ok(())
        }
        async fn create(&mut self, name: &str, cluster: Option<&str>) -> Result<Server> {
            let mut s = server(name, name, "started");
            s.labels.insert(
                SERVER_CLUSTER_LABEL.into(),
                cluster.unwrap_or_default().into(),
            );
            self.servers.push(s.clone());
            assert!(!self.in_danger(), "made before the old one was set aside");
            self.step(format!("create {name}"))?;
            Ok(s)
        }
        async fn has_the_key(&mut self, s: &Server) -> Result<()> {
            self.step(format!("key {}", s.name))
        }
        async fn assign(&mut self, s: &Server) -> Result<()> {
            self.step(format!("assign {}", s.name))?;
            self.holder = Some(s.id.clone());
            assert!(!self.in_danger());
            Ok(())
        }
        async fn answers(&mut self, s: &Server) -> Result<()> {
            assert_eq!(
                self.holder.as_ref(),
                Some(&s.id),
                "asked without the address"
            );
            if s.name != "bastion-old"
                && let Some(left) = &mut self.deaf_after
            {
                if *left == 0 {
                    bail!("no answer");
                }
                *left -= 1;
            }
            self.step(format!("answers {}", s.name))
        }
        async fn power(&mut self, s: &Server, on: bool) -> Result<()> {
            self.step(format!("{} {}", if on { "on" } else { "off" }, s.name))?;
            self.at(s).status = if on { "started" } else { "stopped" }.into();
            Ok(())
        }
        async fn delete(&mut self, s: &Server) -> Result<()> {
            assert_ne!(self.holder.as_ref(), Some(&s.id), "deleting the holder");
            self.step(format!("delete {}", s.name))?;
            self.servers.retain(|x| x.id != s.id);
            Ok(())
        }
        fn now(&self) -> i64 {
            self.now
        }
    }

    fn server(id: &str, name: &str, status: &str) -> Server {
        Server {
            id: id.into(),
            name: name.into(),
            status: status.into(),
            labels: [
                (SERVER_GROUP_LABEL, "bastion"),
                (SERVER_CLUSTER_LABEL, "c1"),
                (SERVER_TEMPLATE_LABEL, "t1"),
                ("mine", "yes"),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .into(),
            ..Server::default()
        }
    }

    fn fake(fails: &[(&str, usize)]) -> Fake {
        Fake {
            servers: vec![server("1", "bastion-old", "started")],
            holder: Some("1".into()),
            fails: fails.iter().map(|(f, n)| (f.to_string(), *n)).collect(),
            now: NOW,
            ..Fake::default()
        }
    }

    /// The old one as it was: running, its group's, with the address, and
    /// nothing beside it.
    fn as_before(f: &Fake) {
        assert_eq!(f.servers, [server("1", "bastion-old", "started")]);
        assert_eq!(f.holder.as_deref(), Some("1"));
    }

    #[tokio::test]
    async fn the_new_one_answers_before_the_address_moves_and_the_old_one_goes_off_last() {
        let mut f = fake(&[]);
        let done = replace(&mut f, "bastion").await.unwrap();
        assert_eq!(
            f.steps(),
            [
                "aside bastion-old",
                "create NEW",
                "key NEW",
                "assign NEW",
                "answers NEW",
                "off bastion-old",
                "answers NEW",
                "off-at bastion-old",
            ]
        );
        let (old, at) = done.old.unwrap();
        assert_eq!((old.name.as_str(), at), ("bastion-old", NOW));
        // Kept, off, and no server of the group for the autoscaler.
        let old = &f.servers[0];
        assert!(is_off(old));
        assert_eq!(old.labels[KEPT_LABEL], "bastion");
        assert_eq!(old.labels[OFF_AT_LABEL], NOW.to_string());
        assert_eq!(old.labels["mine"], "yes");
        for (own, _) in MOVED {
            assert!(!old.labels.contains_key(own), "{own}");
        }
        assert_eq!(f.holder, Some(done.new.id));
    }

    #[tokio::test]
    async fn one_that_never_comes_up_never_gets_the_address() {
        for fails in ["create", "key"] {
            let mut f = fake(&[(fails, 0)]);
            let e = replace(&mut f, "bastion").await.unwrap_err().to_string();
            assert!(e.contains("nothing changed"), "{e}");
            assert!(
                !f.done.iter().any(|d| d.starts_with("assign")),
                "{:?}",
                f.done
            );
            as_before(&f);
        }
    }

    #[tokio::test]
    async fn the_address_goes_back_when_the_new_one_doesnt_answer_on_it() {
        let mut f = fake(&[]);
        f.deaf_after = Some(0);
        let e = replace(&mut f, "bastion").await.unwrap_err().to_string();
        assert!(e.contains("on bastion-old again"), "{e}");
        assert_eq!(
            f.steps(),
            [
                "aside bastion-old",
                "create NEW",
                "key NEW",
                "assign NEW",
                "assign bastion-old",
                "answers bastion-old",
                "delete NEW",
                "restore bastion-old",
            ]
        );
        as_before(&f);
    }

    #[tokio::test]
    async fn the_old_one_is_started_again_when_the_new_one_stops_answering_without_it() {
        let mut f = fake(&[]);
        f.deaf_after = Some(1);
        replace(&mut f, "bastion").await.unwrap_err();
        let steps = f.steps();
        assert_eq!(
            steps[5..],
            [
                "off bastion-old",
                "on bastion-old",
                "assign bastion-old",
                "answers bastion-old",
                "delete NEW",
                "restore bastion-old",
            ]
        );
        as_before(&f);
    }

    #[tokio::test]
    async fn an_address_that_doesnt_move_stays_with_the_old_one() {
        let mut f = fake(&[("assign", 0)]);
        replace(&mut f, "bastion").await.unwrap_err();
        as_before(&f);
    }

    #[tokio::test]
    async fn neither_is_touched_when_none_answers() {
        let mut f = fake(&[("answers", 0)]);
        let e = replace(&mut f, "bastion").await.unwrap_err().to_string();
        assert!(e.contains("left as they are"), "{e}");
        assert_eq!(f.servers.len(), 2);
        assert_eq!(f.holder.as_deref(), Some("1"));
        assert!(!f.done.iter().any(|d| d.starts_with("delete")));
    }

    #[tokio::test]
    async fn back_after_all_starts_the_old_one_and_deletes_the_new() {
        let mut f = fake(&[]);
        replace(&mut f, "bastion").await.unwrap();
        f.done.clear();
        let new = f.new_name();
        assert_eq!(back(&mut f, "bastion").await.unwrap().name, "bastion-old");
        assert_eq!(
            f.done,
            [
                "on bastion-old".to_string(),
                "assign bastion-old".into(),
                "answers bastion-old".into(),
                format!("delete {new}"),
                "restore bastion-old".into(),
            ]
        );
        as_before(&f);
        assert!(back(&mut f, "bastion").await.is_err(), "nothing kept");
    }

    #[tokio::test]
    async fn the_old_one_stays_a_day_and_while_the_new_one_doesnt_answer() {
        let mut f = fake(&[]);
        let new = replace(&mut f, "bastion").await.unwrap().new;
        f.now = NOW + KEEP_SECS - 60;
        let e = remove_old(&mut f, "bastion").await.unwrap_err().to_string();
        assert!(e.contains("may go in 0h01m"), "{e}");
        // Another replacement waits for it too.
        let e = replace(&mut f, "bastion").await.unwrap_err().to_string();
        assert!(e.contains("remove-old"), "{e}");

        f.now = NOW + KEEP_SECS;
        f.fails = vec![("answers".into(), 0)];
        assert!(remove_old(&mut f, "bastion").await.is_err());
        assert_eq!(f.servers.len(), 2);

        // Someone started it again: it's in use.
        f.fails.clear();
        f.servers[0].status = "started".into();
        assert!(remove_old(&mut f, "bastion").await.is_err());
        f.servers[0].status = "stopped".into();

        assert_eq!(
            remove_old(&mut f, "bastion").await.unwrap().name,
            "bastion-old"
        );
        assert_eq!(names(&f.servers), [new.name]);
        assert!(remove_old(&mut f, "bastion").await.is_err());
    }

    #[tokio::test]
    async fn a_replacement_under_way_is_left_to_the_autoscaler() {
        let mut f = fake(&[]);
        // The address on none, one of the group coming up.
        f.holder = None;
        let e = replace(&mut f, "bastion").await.unwrap_err().to_string();
        assert!(e.contains("bastion-old is there already"), "{e}");
        assert!(f.done.is_empty());
    }

    #[tokio::test]
    async fn a_lost_bastion_is_made_again() {
        let mut f = fake(&[]);
        f.holder = None;
        f.servers.clear();
        let done = replace(&mut f, "bastion").await.unwrap();
        assert!(done.old.is_none());
        assert_eq!(
            f.steps(),
            ["create NEW", "key NEW", "assign NEW", "answers NEW"]
        );
        assert_eq!(f.holder, Some(done.new.id));
    }

    #[test]
    fn a_hand_made_bastion_isnt_the_groups_after_the_way_back() {
        let mut s = server("1", "gate", "started");
        for (own, _) in MOVED {
            s.labels.remove(own);
        }
        let before = s.labels.clone();
        s.labels = set_aside(&s, "bastion");
        assert_eq!(s.labels[KEPT_LABEL], "bastion");
        assert_eq!(taken_back(&s), before);
    }
}
