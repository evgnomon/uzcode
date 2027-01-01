// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What a package may use, and what a day may (ADR-0005).
//!
//! Drive runs with nobody watching, so every package has a [`Budget`]: an
//! amount of working time, of tokens, or both; [`DEFAULT_MS`] when nobody
//! says. The uz on it reports what its turn has used while it works
//! ([`Store::use_work_package`]), so the amounts are here when that uz is
//! stopped halfway. Working time is the time turns take: a package that's
//! parked, waiting or in review uses none.
//!
//! Past the budget the uz stops its turn, keeps the work and parks the
//! package ([`Store::park_over_budget`]) with two ways on: the same budget
//! again, or split the rest, for which drive gets one more turn that
//! proposes what's left as packages of its own. A person's yes (an
//! approval, a review sent back) begins the budget afresh too.
//!
//! The [`Day`] adds up what all packages used since midnight. With a limit
//! on it, [`Store::next_work_package`] gives out nothing more once it's
//! reached, until the next day; what runs goes on to its own end.
//!
//! Tokens are all a model reads and writes, from the cache too, as
//! `uz work stats` counts them. What they cost is not looked at here.

use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use uuid::Uuid;

use super::{
    Action, By, EventKind, NewEvent, State, Tx, WorkError, WorkPackage, WorkResult, apply, lock,
    log, with_worker,
};
use crate::store::Store;

/// The working time a package has when nobody gave it a budget: two hours.
pub const DEFAULT_MS: i64 = 2 * 60 * 60 * 1000;

/// A package parked past its budget, waiting for a person's choice.
pub const ASKED: &str = "asked";
/// The choice was to split the rest: drive's next turn does only that.
pub const SPLIT: &str = "split";

/// How much there may be used; `None` is no limit on that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub ms: Option<i64>,
    pub tokens: Option<i64>,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            ms: Some(DEFAULT_MS),
            tokens: None,
        }
    }
}

impl Budget {
    /// `self` when both amounts can be one.
    fn checked(self) -> WorkResult<Self> {
        if [self.ms, self.tokens].into_iter().flatten().any(|n| n <= 0) {
            return Err(WorkError::Invalid(
                "a budget is more than nothing: some working time, some tokens, or both".into(),
            ));
        }
        Ok(self)
    }

    /// `self` as a package's, which has at least one of the two.
    pub(super) fn of_package(self) -> WorkResult<Self> {
        if self.ms.is_none() && self.tokens.is_none() {
            return Err(WorkError::Invalid(
                "a package always has a budget: working time, tokens or both".into(),
            ));
        }
        self.checked()
    }
}

/// `2h`, `1h 30m`, `45s`.
fn time(ms: i64) -> String {
    let s = ms.max(0) / 1000;
    let parts = [(s / 3600, "h"), (s / 60 % 60, "m"), (s % 60, "s")];
    let said: Vec<String> = parts
        .iter()
        .filter(|(n, _)| *n > 0)
        .take(2)
        .map(|(n, unit)| format!("{n}{unit}"))
        .collect();
    match said.is_empty() {
        true => "0s".into(),
        false => said.join(" "),
    }
}

/// `950 tokens`, `12k tokens`, `3.4M tokens`.
fn tokens(n: i64) -> String {
    match n {
        ..1000 => format!("{n} tokens"),
        1000..1_000_000 => format!("{}k tokens", n / 1000),
        _ => format!("{:.1}M tokens", n as f64 / 1e6),
    }
}

/// The budget in words: `2h`, `5.0M tokens`, `2h or 5.0M tokens`, whichever
/// comes first.
fn said(budget: Budget) -> String {
    let both = [budget.ms.map(time), budget.tokens.map(tokens)];
    both.into_iter().flatten().collect::<Vec<_>>().join(" or ")
}

impl WorkPackage {
    pub fn budget(&self) -> Budget {
        Budget {
            ms: self.budget_ms,
            tokens: self.budget_tokens,
        }
    }

    /// Whether it used up what it had.
    pub fn is_over_budget(&self) -> bool {
        [self.left_ms, self.left_tokens]
            .into_iter()
            .flatten()
            .any(|left| left <= 0)
    }
}

/// Whether an answer to a package past its budget picks splitting the rest:
/// the second option, by its number or its words. Anything else goes on.
fn splits(answer: &str) -> bool {
    let answer = answer.trim().to_lowercase();
    let first = answer.split_whitespace().next().unwrap_or_default();
    first.starts_with("split") || matches!(first, "2." | "2)") || answer == "2"
}

/// The question a package past its budget is parked with, and its options.
/// `kept` says where the work is.
fn question(package: &WorkPackage, kept: &str) -> (String, Vec<String>) {
    let budget = said(package.budget());
    let kept = match kept.trim() {
        "" => String::new(),
        kept => format!("\n\n{kept}"),
    };
    (
        format!(
            "{} used up its budget of {budget}, so uz stopped there: {} and {} so far, all its \
             turns together. How should it go on?{kept}",
            package.key,
            time(package.used_ms),
            tokens(package.used_tokens),
        ),
        vec![
            format!("The same budget again: {budget}"),
            "Split the rest: uz hands in what's done and proposes what's left as smaller packages"
                .into(),
        ],
    )
}

/// `package`'s budget begins again from what it has used, `over_budget` as
/// given.
async fn begin(tx: &mut Tx, package: &WorkPackage, over: Option<&str>) -> WorkResult<()> {
    sqlx::query(
        "UPDATE work_packages SET budget_from_ms = used_ms, budget_from_tokens = used_tokens,
             over_budget = $2
         WHERE id = $1",
    )
    .bind(package.id)
    .bind(over)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// What `action` on `package` does to its budget: a person's yes to more
/// work begins it again.
pub(super) async fn moved(tx: &mut Tx, package: &WorkPackage, action: &Action) -> WorkResult<()> {
    match action {
        Action::Approve { .. } | Action::Reopen { .. } => begin(tx, package, None).await,
        Action::Answer { answer } if package.over_budget.as_deref() == Some(ASKED) => {
            begin(tx, package, splits(answer).then_some(SPLIT)).await
        }
        _ => Ok(()),
    }
}

/// What all packages together used today, and what they may.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow, Serialize)]
pub struct Day {
    pub day: NaiveDate,
    pub used_ms: i64,
    pub used_tokens: i64,
    /// `None` is no limit.
    pub limit_ms: Option<i64>,
    pub limit_tokens: Option<i64>,
    /// A limit is reached: nothing new is given out until `ends_at`.
    pub paused: bool,
    /// When the next day begins, in `zone`.
    pub ends_at: DateTime<Utc>,
    pub zone: String,
}

impl Store {
    /// The uz `by` on `key` saying what its turn, named `turn`, has used up
    /// to now, in all: said again, only what's new counts, and an older
    /// report that comes late changes nothing. What a turn used is taken in
    /// wherever its package is by now.
    pub async fn use_work_package(
        &self,
        key: &str,
        turn: &str,
        ms: i64,
        tokens: i64,
    ) -> WorkResult<WorkPackage> {
        if turn.is_empty() || turn.len() > 200 || turn.contains(char::is_whitespace) {
            return Err(WorkError::Invalid("a turn has a name of one word".into()));
        }
        if ms < 0 || tokens < 0 {
            return Err(WorkError::Invalid(
                "a turn uses no less than nothing".into(),
            ));
        }
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        let (had_ms, had_tokens): (i64, i64) = sqlx::query_as(
            "SELECT COALESCE(sum(ms), 0)::bigint, COALESCE(sum(tokens), 0)::bigint
             FROM work_usage WHERE package_id = $1 AND turn = $2",
        )
        .bind(package.id)
        .bind(turn)
        .fetch_one(&mut *tx)
        .await?;
        let (ms, tokens) = ((ms - had_ms).max(0), (tokens - had_tokens).max(0));
        sqlx::query(
            "INSERT INTO work_usage (package_id, turn, day, ms, tokens)
             SELECT $1, $2, ($5 AT TIME ZONE zone)::date, $3, $4 FROM work_limits
             ON CONFLICT (package_id, turn, day)
             DO UPDATE SET ms = work_usage.ms + $3, tokens = work_usage.tokens + $4",
        )
        .bind(package.id)
        .bind(turn)
        .bind(ms)
        .bind(tokens)
        .bind(Utc::now())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE work_packages SET used_ms = used_ms + $2, used_tokens = used_tokens + $3
             WHERE id = $1",
        )
        .bind(package.id)
        .bind(ms)
        .bind(tokens)
        .execute(&mut *tx)
        .await?;
        self.commit_and_read(tx, &package.key).await
    }

    /// The uz `by` parking `key`, which it's on, past its budget; `kept`
    /// says where its work is. Refused while there's some left: someone gave
    /// it more meanwhile.
    pub async fn park_over_budget(
        &self,
        key: &str,
        by: By<'_>,
        kept: &str,
    ) -> WorkResult<WorkPackage> {
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        if package.state != State::InProgress {
            return Err(WorkError::Refused {
                key: package.key,
                from: package.state,
                action: "parked past its budget",
            });
        }
        with_worker(&package, by, "parked")?;
        if !package.is_over_budget() {
            return Err(WorkError::WithinBudget(package.key));
        }
        let (question, options) = question(&package, kept);
        apply(&mut tx, &package, by, &Action::Park { question, options }).await?;
        sqlx::query("UPDATE work_packages SET over_budget = $2 WHERE id = $1")
            .bind(package.id)
            .bind(ASKED)
            .execute(&mut *tx)
            .await?;
        self.commit_and_read(tx, &package.key).await
    }

    /// A person, `actor`, giving `key` another budget, while it isn't
    /// closed. What it used of the one before counts, so one that's past it
    /// goes on with the difference once it's answered.
    pub async fn set_work_package_budget(
        &self,
        key: &str,
        actor: &Uuid,
        budget: Budget,
    ) -> WorkResult<WorkPackage> {
        let budget = budget.of_package()?;
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        if package.state.is_closed() {
            return Err(WorkError::Refused {
                key: package.key,
                from: package.state,
                action: "given a budget",
            });
        }
        if budget != package.budget() {
            let now = Utc::now();
            sqlx::query(
                "UPDATE work_packages SET budget_ms = $2, budget_tokens = $3, updated_at = $4
                 WHERE id = $1",
            )
            .bind(package.id)
            .bind(budget.ms)
            .bind(budget.tokens)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            let note = format!("budget: {} (was {})", said(budget), said(package.budget()));
            let event = NewEvent::note(EventKind::Edit, &note);
            log(&mut tx, package.id, actor, event, now).await?;
        }
        self.commit_and_read(tx, &package.key).await
    }

    /// Today, where the limit's days are.
    pub async fn work_day(&self) -> WorkResult<Day> {
        let pool = self.work_pool().await?;
        Ok(sqlx::query_as(
            "SELECT day, used_ms, used_tokens, limit_ms, limit_tokens, zone,
                    COALESCE(used_ms >= limit_ms, FALSE)
                    OR COALESCE(used_tokens >= limit_tokens, FALSE) AS paused,
                    (day + 1)::timestamp AT TIME ZONE zone AS ends_at
             FROM (
                 SELECT d.day, l.zone, l.day_ms AS limit_ms, l.day_tokens AS limit_tokens,
                        (SELECT COALESCE(sum(u.ms), 0)::bigint
                         FROM work_usage u WHERE u.day = d.day) AS used_ms,
                        (SELECT COALESCE(sum(u.tokens), 0)::bigint
                         FROM work_usage u WHERE u.day = d.day) AS used_tokens
                 FROM work_limits l
                 CROSS JOIN LATERAL (SELECT ($1 AT TIME ZONE l.zone)::date AS day) d
             ) today",
        )
        .bind(Utc::now())
        .fetch_one(&pool)
        .await?)
    }

    /// A person, `actor`, setting what a day may use, none for no limit;
    /// `zone` is where its days begin, like `Europe/Berlin` (as it was
    /// without one).
    pub async fn set_work_day_limit(
        &self,
        actor: &Uuid,
        limit: Budget,
        zone: Option<&str>,
    ) -> WorkResult<Day> {
        let limit = limit.checked()?;
        let pool = self.work_pool().await?;
        if let Some(zone) = zone {
            let known: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = $1)",
            )
            .bind(zone)
            .fetch_one(&pool)
            .await?;
            if !known {
                return Err(WorkError::Invalid(format!(
                    "there's no time zone {zone:?}; one is like Europe/Berlin"
                )));
            }
        }
        sqlx::query(
            "UPDATE work_limits SET day_ms = $1, day_tokens = $2, zone = COALESCE($3, zone),
                 set_by = $4, set_at = $5",
        )
        .bind(limit.ms)
        .bind(limit.tokens)
        .bind(zone)
        .bind(actor)
        .bind(Utc::now())
        .execute(&pool)
        .await?;
        self.work_day().await
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{approve, new_package};
    use super::super::{NewPackage, WorkResult};
    use super::*;

    const MINUTE: i64 = 60_000;

    fn by<'a>(id: &'a Uuid, worker: &'a str) -> By<'a> {
        By {
            id,
            worker: Some(worker),
            via: None,
        }
    }

    fn minutes(n: i64) -> Budget {
        Budget {
            ms: Some(n * MINUTE),
            tokens: None,
        }
    }

    fn answer(text: &str) -> Action {
        Action::Answer {
            answer: text.into(),
        }
    }

    /// An approved package with `budget`.
    async fn made(store: &Store, person: &Uuid, budget: Option<Budget>) -> String {
        let new = NewPackage {
            budget,
            ..new_package("a package")
        };
        let key = store.create_work_package(person, new).await.unwrap().key;
        approve(store, &key, person).await;
        key
    }

    async fn next(store: &Store, drive: By<'_>) -> Option<String> {
        let next = store.next_work_package(drive, "dev", &[], None);
        let taken = next.await.unwrap();
        taken.map(|p| p.key)
    }

    #[test]
    fn amounts_read_as_a_person_says_them() {
        assert_eq!(said(Budget::default()), "2h");
        assert_eq!(said(minutes(1)), "1m");
        let both = Budget {
            ms: Some(90 * MINUTE),
            tokens: Some(5_000_000),
        };
        assert_eq!(said(both), "1h 30m or 5.0M tokens");
        assert_eq!((time(61_500), time(0)), ("1m 1s".into(), "0s".into()));
        assert_eq!(tokens(950), "950 tokens");
        assert_eq!(tokens(12_345), "12k tokens");
        for yes in ["2", "2.", "2) please", "Split the rest: uz ...", "split it"] {
            assert!(splits(yes), "{yes}");
        }
        for no in [
            "1",
            "The same budget again: 2h",
            "2 hours more",
            "don't split",
            "go on",
        ] {
            assert!(!splits(no), "{no}");
        }
        assert!(minutes(0).of_package().is_err());
        let none = Budget {
            ms: None,
            tokens: None,
        };
        assert!(none.of_package().is_err(), "a package always has one");
        assert!(none.checked().is_ok(), "a day needs no limit");
    }

    /// The uz that counted is gone, and its successor's first report comes
    /// on top of what the board kept.
    #[tokio::test]
    async fn what_was_used_survives_a_restart() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let key = made(store, &person, None).await;
        let dev = by(&drive, "dev");
        assert_eq!(next(store, dev).await, Some(key.clone()));
        let package = store.work_package(&key).await.unwrap();
        assert_eq!(package.budget(), Budget::default());
        assert_eq!(package.left_ms, Some(DEFAULT_MS));

        let used = |turn: &'static str, ms, tokens| store.use_work_package(&key, turn, ms, tokens);
        used("one", MINUTE, 1000).await.unwrap();
        used("one", 3 * MINUTE, 5000).await.unwrap();
        // A report that was slow on the way.
        used("one", 2 * MINUTE, 3000).await.unwrap();
        // Cut off there; the next turn counts from nothing again.
        let package = used("two", 10 * MINUTE, 7000).await.unwrap();
        assert_eq!(
            (package.used_ms, package.used_tokens),
            (13 * MINUTE, 12_000)
        );
        assert_eq!(package.left_ms, Some(DEFAULT_MS - 13 * MINUTE));
        assert_eq!(package.left_tokens, None);
        let day = store.work_day().await.unwrap();
        assert_eq!((day.used_ms, day.used_tokens), (13 * MINUTE, 12_000));
        assert!(!day.paused);

        // Parked and answered, it's still at what it was at: only working
        // time counts, and an answer to another question gives no more.
        let park = Action::Park {
            question: "which way?".into(),
            options: vec![],
        };
        store.advance_work_package(&key, dev, &park).await.unwrap();
        let package = store
            .advance_work_package(&key, &person, &answer("left"))
            .await
            .unwrap();
        assert_eq!(package.left_ms, Some(DEFAULT_MS - 13 * MINUTE));
        for (turn, ms) in [("", 1), ("a b", 1), ("three", -1)] {
            let refused = store.use_work_package(&key, turn, ms, 0).await;
            assert!(matches!(refused, Err(WorkError::Invalid(_))), "{turn} {ms}");
        }
    }

    #[tokio::test]
    async fn past_its_budget_a_package_waits_for_a_choice() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let dev = by(&drive, "dev");
        let key = made(store, &person, Some(minutes(1))).await;
        next(store, dev).await.unwrap();
        store
            .use_work_package(&key, "one", MINUTE - 1, 9)
            .await
            .unwrap();
        let early = store.park_over_budget(&key, dev, "").await;
        assert!(
            matches!(early, Err(WorkError::WithinBudget(_))),
            "{early:?}"
        );

        store
            .use_work_package(&key, "one", MINUTE + 5000, 34_000)
            .await
            .unwrap();
        let other = store.park_over_budget(&key, by(&drive, "dev-2"), "").await;
        assert!(
            matches!(other, Err(WorkError::Elsewhere { .. })),
            "{other:?}"
        );
        let parked = store
            .park_over_budget(&key, dev, "Its work is on wp-1.")
            .await
            .unwrap();
        assert_eq!(parked.state, State::Parked);
        assert_eq!(parked.over_budget.as_deref(), Some(ASKED));
        let events = store.work_package_events(&key).await.unwrap();
        let asked = events.last().unwrap();
        assert_eq!(asked.kind, EventKind::Decision);
        for said in [
            "budget of 1m",
            "1m 5s and 34k tokens",
            "Its work is on wp-1.",
        ] {
            assert!(asked.body.contains(said), "{said}: {}", asked.body);
        }
        let options = asked.options.clone().unwrap();
        assert_eq!(options.len(), 2);

        // The same again, and once more past it: split.
        let again = store
            .advance_work_package(&key, &person, &answer(&options[0]))
            .await
            .unwrap();
        assert_eq!((again.left_ms, again.over_budget), (Some(MINUTE), None));
        assert_eq!(again.used_ms, MINUTE + 5000, "what it used stays");
        next(store, dev).await.unwrap();
        store
            .use_work_package(&key, "two", 2 * MINUTE, 0)
            .await
            .unwrap();
        store.park_over_budget(&key, dev, "").await.unwrap();
        let split = store
            .advance_work_package(&key, &person, &answer(&options[1]))
            .await
            .unwrap();
        assert_eq!(split.over_budget.as_deref(), Some(SPLIT));
        assert_eq!(split.left_ms, Some(MINUTE));

        // Handed in and sent back: a person wants more of it.
        next(store, dev).await.unwrap();
        store
            .use_work_package(&key, "three", 2 * MINUTE, 0)
            .await
            .unwrap();
        let finish = Action::Finish {
            summary: "split".into(),
        };
        store
            .advance_work_package(&key, dev, &finish)
            .await
            .unwrap();
        let reopen = Action::Reopen {
            notes: "and the docs".into(),
        };
        let back = store
            .advance_work_package(&key, &person, &reopen)
            .await
            .unwrap();
        assert_eq!((back.left_ms, back.over_budget), (Some(MINUTE), None));
    }

    #[tokio::test]
    async fn a_person_changes_a_budget_and_tokens_count_too() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let key = made(store, &person, None).await;
        next(store, by(&drive, "dev")).await.unwrap();
        store
            .use_work_package(&key, "one", MINUTE, 6000)
            .await
            .unwrap();
        let only_tokens = Budget {
            ms: None,
            tokens: Some(5000),
        };
        let set = |budget| store.set_work_package_budget(&key, &person, budget);
        let package = set(only_tokens).await.unwrap();
        assert_eq!((package.left_ms, package.left_tokens), (None, Some(-1000)));
        assert!(package.is_over_budget());
        let events = store.work_package_events(&key).await.unwrap();
        assert_eq!(events.last().unwrap().body, "budget: 5k tokens (was 2h)");
        let nothing: WorkResult<_> = set(Budget {
            ms: None,
            tokens: None,
        })
        .await;
        assert!(matches!(nothing, Err(WorkError::Invalid(_))));
    }

    #[tokio::test]
    async fn a_day_at_its_limit_gives_out_nothing_new() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let dev = by(&drive, "dev");
        let first = made(store, &person, None).await;
        let second = made(store, &person, None).await;
        let limit = |budget, zone| store.set_work_day_limit(&person, budget, zone);
        assert!(limit(minutes(5), Some("Europe/Nowhere")).await.is_err());
        let day = limit(minutes(5), Some("Europe/Berlin")).await.unwrap();
        assert_eq!((day.limit_ms, day.paused), (Some(5 * MINUTE), false));
        assert_eq!(day.zone, "Europe/Berlin");
        assert!(day.ends_at > Utc::now());
        assert!(day.ends_at <= Utc::now() + chrono::Duration::hours(25));

        assert_eq!(next(store, dev).await, Some(first.clone()));
        store
            .use_work_package(&first, "one", 5 * MINUTE, 0)
            .await
            .unwrap();
        assert!(store.work_day().await.unwrap().paused);
        assert_eq!(next(store, by(&drive, "dev-2")).await, None);
        // The one it's on is still its own to finish.
        assert_eq!(
            store.work_package(&first).await.unwrap().state,
            State::InProgress
        );

        // As if that was yesterday.
        let pool = store.work_pool().await.unwrap();
        sqlx::query("UPDATE work_usage SET day = day - 1")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(next(store, by(&drive, "dev-2")).await, Some(second));

        // And without a limit there's nothing to reach.
        store
            .use_work_package(&first, "two", 50 * MINUTE, 0)
            .await
            .unwrap();
        assert!(store.work_day().await.unwrap().paused);
        let none = Budget {
            ms: None,
            tokens: None,
        };
        let day = limit(none, None).await.unwrap();
        assert!(!day.paused);
        assert_eq!(day.zone, "Europe/Berlin", "the zone stays");
    }
}
