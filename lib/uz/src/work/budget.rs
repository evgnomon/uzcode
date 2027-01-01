// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz work budget` and `uz work limit`: what a package may use before it's
//! parked, and what all of them may use in a day. The amounts are read as a
//! person types them, `1h30m` and `5M`, and the board keeps milliseconds and
//! tokens (`lib/api/src/work/budgets.rs`).

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use super::text;
use crate::chat::{elapsed, short};

/// What takes an amount away.
const NONE: &str = "none";

/// `2h`, `90m`, `1h30m` or `45s` in milliseconds.
fn time(given: &str) -> Result<i64> {
    let wrong = || format!("a time is like 2h, 90m or 1h30m, not {given:?}");
    let mut ms = 0i64;
    let mut number = String::new();
    for c in given.chars().filter(|c| !c.is_whitespace()) {
        let unit = match c.to_ascii_lowercase() {
            '0'..='9' => {
                number.push(c);
                continue;
            }
            'h' => 3_600_000,
            'm' => 60_000,
            's' => 1000,
            _ => bail!(wrong()),
        };
        let n: i64 = number.parse().with_context(wrong)?;
        ms = n
            .checked_mul(unit)
            .and_then(|n| ms.checked_add(n))
            .with_context(wrong)?;
        number.clear();
    }
    if !number.is_empty() || ms == 0 {
        bail!(wrong());
    }
    Ok(ms)
}

/// `5M`, `1.2M`, `500k` or `200000` as a count.
fn tokens(given: &str) -> Result<i64> {
    let wrong = || format!("tokens are like 5M, 500k or 200000, not {given:?}");
    let low = given.trim().to_ascii_lowercase();
    let (number, by) = match (low.strip_suffix('m'), low.strip_suffix('k')) {
        (Some(n), _) => (n, 1e6),
        (_, Some(n)) => (n, 1e3),
        _ => (low.as_str(), 1.0),
    };
    let plain = |c: char| c.is_ascii_digit() || c == '.';
    if !number.chars().all(plain) {
        bail!(wrong());
    }
    let n = (number.parse::<f64>().with_context(wrong)? * by).round();
    if !(1.0..=1e15).contains(&n) {
        bail!(wrong());
    }
    Ok(n as i64)
}

/// The budget with what's `given` in place of what it `had`; `none` takes
/// an amount away.
pub fn changed(had: (&Value, &Value), given: (Option<&str>, Option<&str>)) -> Result<Value> {
    let amount = |had: &Value, given: Option<&str>, read: fn(&str) -> Result<i64>| {
        Ok::<_, anyhow::Error>(match given {
            None => had.clone(),
            Some(given) if given.trim().eq_ignore_ascii_case(NONE) => Value::Null,
            Some(given) => json!(read(given)?),
        })
    };
    Ok(json!({
        "ms": amount(had.0, given.0, time)?,
        "tokens": amount(had.1, given.1, tokens)?,
    }))
}

fn count(value: &Value) -> u64 {
    value.as_i64().unwrap_or(0).max(0) as u64
}

/// Time and tokens in words, those that are given.
fn amounts(ms: &Value, tokens: &Value, join: &str) -> Option<String> {
    let mut said = Vec::new();
    if ms.is_i64() {
        said.push(elapsed(count(ms) / 1000));
    }
    if tokens.is_i64() {
        said.push(format!("{} tokens", short(count(tokens))));
    }
    (!said.is_empty()).then(|| said.join(join))
}

/// `budget 2h 00m, 48m 00s left; used 1h 12m and 23.4M tokens`; nothing from
/// a board that has no budgets.
pub fn line(package: &Value) -> Option<String> {
    let budget = amounts(&package["budget_ms"], &package["budget_tokens"], " or ")?;
    let used = amounts(&package["used_ms"], &package["used_tokens"], " and ")?;
    let left = amounts(&package["left_ms"], &package["left_tokens"], " and ")?;
    Some(format!("budget {budget}, {left} left; used {used} in all"))
}

/// A package's budget, for `uz work budget`.
pub fn budget_text(package: &Value) -> Result<String> {
    let line = line(package).context("this board has no budgets yet")?;
    Ok(format!("{}: {line}\n", text(&package["key"])))
}

/// What today used, and of what: a line below the board, and what `uz work
/// limit` prints.
pub fn day_text(answer: &Value) -> String {
    let day = &answer["day"];
    let Some(used) = amounts(&day["used_ms"], &day["used_tokens"], " and ") else {
        return String::new();
    };
    let Some(limit) = amounts(&day["limit_ms"], &day["limit_tokens"], " or ") else {
        return format!("today: {used}, no limit for a day\n");
    };
    let paused = match day["paused"] == true {
        true => format!(
            "; that's reached, so new packages wait until midnight ({})",
            text(&day["zone"])
        ),
        false => String::new(),
    };
    format!("today: {used} of {limit}{paused}\n")
}

/// The time zone of this machine, where a day's limit begins and ends.
pub fn zone() -> Option<String> {
    iana_time_zone::get_timezone().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_are_read_as_typed() {
        for (given, ms) in [
            ("1m", 60_000),
            ("2h", 7_200_000),
            ("1h30m", 5_400_000),
            ("1H 30M", 5_400_000),
            ("45s", 45_000),
        ] {
            assert_eq!(time(given).unwrap(), ms, "{given}");
        }
        for bad in [
            "",
            "2",
            "h",
            "0m",
            "1.5h",
            "-1h",
            "2d",
            "99999999999999999h",
        ] {
            assert!(time(bad).is_err(), "{bad}");
        }
        for (given, n) in [
            ("5M", 5_000_000),
            ("1.2m", 1_200_000),
            ("500k", 500_000),
            ("7", 7),
        ] {
            assert_eq!(tokens(given).unwrap(), n, "{given}");
        }
        for bad in ["", "M", "0", "-5", "1e9", "inf", "5G"] {
            assert!(tokens(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_change_leaves_the_other_amount() {
        let (two, none) = (json!(7_200_000), Value::Null);
        let change = |time, tokens| changed((&two, &none), (time, tokens));
        assert_eq!(
            change(None, Some("5M")).unwrap(),
            json!({"ms": 7_200_000, "tokens": 5_000_000})
        );
        assert_eq!(
            change(Some("none"), Some("5M")).unwrap(),
            json!({"ms": null, "tokens": 5_000_000})
        );
        assert_eq!(
            change(Some("1m"), None).unwrap(),
            json!({"ms": 60_000, "tokens": null})
        );
    }

    #[test]
    fn says_what_was_used() {
        let p = json!({
            "key": "WP-3", "budget_ms": 7_200_000, "budget_tokens": null, "used_ms": 4_320_000,
            "used_tokens": 23_400_000, "left_ms": 2_880_000, "left_tokens": null,
        });
        assert_eq!(
            budget_text(&p).unwrap(),
            "WP-3: budget 2h 00m, 48m 00s left; used 1h 12m and 23.4M tokens in all\n"
        );
        assert!(budget_text(&json!({"key": "WP-3"})).is_err());
        let mut b = json!({"day": {
            "used_ms": 60_000, "used_tokens": 5, "limit_ms": null, "limit_tokens": null,
            "paused": false, "zone": "Europe/Berlin",
        }});
        assert_eq!(
            day_text(&b),
            "today: 1m 00s and 5 tokens, no limit for a day\n"
        );
        b["day"]["limit_ms"] = json!(60_000);
        b["day"]["paused"] = json!(true);
        assert_eq!(
            day_text(&b),
            "today: 1m 00s and 5 tokens of 1m 00s; that's reached, so new packages wait until \
             midnight (Europe/Berlin)\n"
        );
        assert_eq!(day_text(&json!({})), "");
    }
}
