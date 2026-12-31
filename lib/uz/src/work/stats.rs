// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz work stats`: what the sessions on the work packages took. uz counts
//! as it works (`chat/stats.rs`) and the API gives the counts back, a
//! session each; here they're added up and printed. A session's subagents
//! are counted apart from it, so every total takes them in, except the
//! context, which is the biggest of the sessions' own.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::text;
use crate::chat::{elapsed, short};

/// What one session took, or many.
#[derive(Default, Debug, Clone, PartialEq)]
struct Sum {
    sessions: u64,
    /// The sessions whose tokens nobody counted.
    uncounted: u64,
    ms: u64,
    model_ms: u64,
    tool_ms: u64,
    requests: u64,
    /// The prompts' tokens, `cached` and `written` among them.
    input: u64,
    cached: u64,
    output: u64,
    context: u64,
    window: u64,
    compactions: u64,
    tools: BTreeMap<String, (u64, u64)>,
    subagents: u64,
    /// By kind and model.
    kinds: BTreeMap<String, Sum>,
    background: u64,
    outlived: u64,
    killed: u64,
    failed: u64,
    at_once: u64,
}

fn n(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

/// `1 job`, `2 jobs`.
fn plural(count: u64, one: &str) -> String {
    format!("{count} {one}{}", if count == 1 { "" } else { "s" })
}

impl Sum {
    fn of<'a>(stats: impl IntoIterator<Item = &'a Value>) -> Sum {
        let mut sum = Sum::default();
        for stats in stats {
            sum.session(stats);
        }
        sum
    }

    fn session(&mut self, stats: &Value) {
        self.sessions += 1;
        self.ms += n(&stats["ms"]);
        self.model_ms += n(&stats["model_ms"]);
        self.tool_ms += n(&stats["tool_ms"]);
        self.count(stats);
        let context = &stats["context"];
        if n(&context["max"]) > self.context {
            self.context = n(&context["max"]);
            self.window = n(&context["window"]);
        }
        let jobs = &stats["jobs"];
        self.background += n(&jobs["background"]);
        self.outlived += n(&jobs["outlived"]);
        self.killed += n(&jobs["killed"]);
        self.failed += n(&jobs["failed"]);
        self.at_once = self.at_once.max(n(&jobs["at_once"]));
        if !stats["output"].is_u64() {
            self.uncounted += 1;
            // Its messages still tell how many it handed off.
            self.subagents += n(&stats["tools"]["task"]["calls"]);
        }
        for sub in stats["subagents"].as_array().into_iter().flatten() {
            self.subagents += 1;
            self.count(sub);
            let model = text(&sub["model"]);
            let model = model.rsplit('/').next().unwrap_or(model);
            let kind = format!("{} on {model}", text(&sub["kind"]));
            let kind = self.kinds.entry(kind).or_default();
            kind.sessions += 1;
            kind.ms += n(&sub["ms"]);
            kind.count(sub);
            kind.context = kind.context.max(n(&sub["context"]["max"]));
            kind.failed += u64::from(sub["failed"] == true);
        }
    }

    /// The requests, tokens and tools of a session or a subagent.
    fn count(&mut self, stats: &Value) {
        let cached = n(&stats["cached"]);
        self.requests += n(&stats["requests"]);
        self.input += n(&stats["input"]) + cached + n(&stats["written"]);
        self.cached += cached;
        self.output += n(&stats["output"]);
        self.compactions += n(&stats["compactions"]);
        for (name, calls) in stats["tools"].as_object().into_iter().flatten() {
            let tool = self.tools.entry(name.clone()).or_default();
            tool.0 += n(&calls["calls"]);
            tool.1 += n(&calls["failed"]);
        }
    }

    /// Whether any of it had its tokens counted.
    fn counted(&self) -> bool {
        self.sessions > self.uncounted
    }

    fn jobs(&self) -> u64 {
        self.background + self.outlived
    }

    fn time(&self) -> String {
        elapsed(self.ms / 1000)
    }

    /// `1.2M in (91% cached), 12k out`.
    fn tokens(&self) -> String {
        format!(
            "{} in ({}% cached), {} out",
            short(self.input),
            self.cached_pct(),
            short(self.output)
        )
    }

    fn cached_pct(&self) -> u64 {
        100 * self.cached / self.input.max(1)
    }

    /// `130k, 13% of 1.0M`.
    fn context(&self) -> String {
        match self.window {
            0 => short(self.context),
            window => format!(
                "{}, {}% of {}",
                short(self.context),
                100 * self.context / window,
                short(window)
            ),
        }
    }

    /// The table's cells from TIME on; `-` for what wasn't counted.
    fn cells(&self) -> [String; 9] {
        let calls: u64 = self.tools.values().map(|(calls, _)| calls).sum();
        let counted = |cell: String| match self.counted() {
            true => cell,
            false => "-".into(),
        };
        [
            self.time(),
            self.requests.to_string(),
            calls.to_string(),
            counted(short(self.input)),
            counted(format!("{}%", self.cached_pct())),
            counted(short(self.output)),
            counted(short(self.context)),
            self.subagents.to_string(),
            counted(self.jobs().to_string()),
        ]
    }

    /// What a table has no room for, a line each.
    fn details(&self) -> String {
        let mut out = String::new();
        let mut line = |head: &str, said: String| out += &format!("{head:<10} {said}\n");
        if self.counted() {
            line(
                "time",
                format!(
                    "{} waiting on the model, {} running tools",
                    elapsed(self.model_ms / 1000),
                    elapsed(self.tool_ms / 1000)
                ),
            );
            line("tokens", self.tokens());
            let summed = match self.compactions {
                0 => String::new(),
                times => format!("; summed up {}", plural(times, "time")),
            };
            line("context", format!("largest {}{summed}", self.context()));
        }
        if !self.tools.is_empty() {
            let mut tools: Vec<_> = self.tools.iter().collect();
            tools.sort_by_key(|(name, (calls, _))| (std::cmp::Reverse(*calls), *name));
            let tools: Vec<String> = tools
                .into_iter()
                .map(|(name, (calls, failed))| match failed {
                    0 => format!("{name} {calls}"),
                    failed => format!("{name} {calls} ({failed} failed)"),
                })
                .collect();
            line("tools", tools.join(", "));
        }
        for (kind, sum) in &self.kinds {
            let failed = match sum.failed {
                0 => String::new(),
                failed => format!(", {failed} failed"),
            };
            line(
                "subagents",
                format!(
                    "{} {kind}{failed}: {}, {}, {}, largest context {}",
                    sum.sessions,
                    sum.time(),
                    plural(sum.requests, "request"),
                    sum.tokens(),
                    short(sum.context)
                ),
            );
        }
        if self.jobs() > 0 {
            let mut said = vec![
                format!("{} started in the background", self.background),
                format!("{} ran past the timeout", self.outlived),
            ];
            if self.killed > 0 {
                said.push(format!("{} stopped", self.killed));
            }
            if self.failed > 0 {
                said.push(format!("{} failed", self.failed));
            }
            said.push(format!("{} at once at most", self.at_once));
            line("jobs", said.join(", "));
        }
        if self.uncounted > 0 {
            line(
                "not known",
                format!(
                    "the tokens, context and jobs of {}: from before uz counted them",
                    plural(self.uncounted, "session")
                ),
            );
        }
        out
    }
}

/// What a session took in a line, for the package's log: `5m 12s, 14
/// requests, 1.2M in (91% cached), 12k out, largest context 130k, 13% of
/// 1.0M, 2 subagents, 1 job`. Nothing when it wasn't counted.
pub fn line(stats: &Value) -> Option<String> {
    let sum = Sum::of([stats]);
    if !sum.counted() || sum.requests == 0 {
        return None;
    }
    Some(format!(
        "{}, {}, {}, largest context {}, {}, {}",
        sum.time(),
        plural(sum.requests, "request"),
        sum.tokens(),
        sum.context(),
        plural(sum.subagents, "subagent"),
        plural(sum.jobs(), "job")
    ))
}

const CELLS: [&str; 9] = [
    "TIME",
    "REQUESTS",
    "TOOLS",
    "IN",
    "CACHED",
    "OUT",
    "CONTEXT",
    "SUBAGENTS",
    "JOBS",
];

/// Rows of cells in columns, the first `left` of them to the left.
fn table(rows: &[Vec<String>], left: usize) -> String {
    let mut widths: Vec<usize> = Vec::new();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            let width = cell.chars().count();
            match widths.get_mut(i) {
                Some(w) => *w = width.max(*w),
                None => widths.push(width),
            }
        }
    }
    let mut out = String::new();
    for row in rows {
        let cells: Vec<String> = row
            .iter()
            .zip(&widths)
            .enumerate()
            .map(|(i, (cell, &width))| match i < left {
                true => format!("{cell:<width$}"),
                false => format!("{cell:>width$}"),
            })
            .collect();
        out += cells.join("  ").trim_end();
        out.push('\n');
    }
    out
}

fn row(head: &[&str], cells: impl IntoIterator<Item = String>) -> Vec<String> {
    head.iter().map(|s| s.to_string()).chain(cells).collect()
}

/// A package, as `GET /work/{key}` has it: a row for each session on it,
/// then what they took together.
pub fn package_text(answer: &Value) -> String {
    let head = format!("{}: {}\n", text(&answer["key"]), text(&answer["title"]));
    let sessions = answer["sessions"].as_array().cloned().unwrap_or_default();
    if sessions.is_empty() {
        return format!("{head}No session has worked on it yet.\n");
    }
    let mut rows = vec![row(&["SESSION", "UZ", "MODEL"], CELLS.map(String::from))];
    for s in &sessions {
        let agent = text(&s["agent"]);
        rows.push(row(
            &[
                text(&s["session"]),
                s["worker"].as_str().unwrap_or("-"),
                agent.rsplit(['/', ' ']).next().unwrap_or(agent),
            ],
            Sum::of([&s["stats"]]).cells(),
        ));
    }
    let sum = Sum::of(sessions.iter().map(|s| &s["stats"]));
    let workers: BTreeSet<&str> = sessions
        .iter()
        .filter_map(|s| s["worker"].as_str())
        .collect();
    let workers = format!("{} uz", workers.len());
    if sessions.len() > 1 {
        rows.push(row(&["total", &workers, ""], sum.cells()));
    }
    format!("{head}\n{}\n{}", table(&rows, 3), sum.details())
}

/// Every package a session worked on, from `GET /work/stats` and the board:
/// the one that took the most tokens first, then the most requests.
pub fn board_text(answer: &Value, board: &Value) -> String {
    let mut by_key: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    let sessions = answer["sessions"].as_array();
    for s in sessions.into_iter().flatten() {
        by_key.entry(text(&s["key"])).or_default().push(&s["stats"]);
    }
    if by_key.is_empty() {
        return "No session has worked on a package yet.\n".into();
    }
    let titles: BTreeMap<&str, &str> = board["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| (text(&p["key"]), text(&p["title"])))
        .collect();
    let all = Sum::of(by_key.values().flatten().copied());
    let mut sums: Vec<(&str, Sum)> = by_key
        .into_iter()
        .map(|(key, stats)| (key, Sum::of(stats)))
        .collect();
    sums.sort_by_key(|(_, s)| std::cmp::Reverse((s.input + s.output, s.requests)));
    let line = |key: &str, sum: &Sum, title: &str| {
        let mut cells = row(&[key], [sum.sessions.to_string()]);
        cells.extend(sum.cells());
        // Its two spaces are the column's, however long the title is.
        cells.push(title.chars().take(60).collect());
        cells
    };
    let mut head = row(&["PACKAGE", "SESSIONS"], CELLS.map(String::from));
    head.push(String::new());
    let mut rows = vec![head];
    for (key, sum) in &sums {
        rows.push(line(key, sum, titles.get(key).unwrap_or(&"")));
    }
    rows.push(line("total", &all, ""));
    // The titles last, to the left: the widest first column is the key's.
    let width = rows
        .iter()
        .filter_map(|r| r.last())
        .map(|t| t.chars().count())
        .max()
        .unwrap_or(0);
    for title in rows.iter_mut().filter_map(|r| r.last_mut()) {
        *title = format!("{title:<width$}");
    }
    format!("{}\n{}", table(&rows, 1), all.details())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn counted() -> Value {
        json!({
            "started": "2026-12-31T03:28:21+01:00", "ms": 312_000, "model_ms": 200_000,
            "tool_ms": 100_000, "requests": 14, "input": 10_000, "cached": 900_000,
            "written": 90_000, "output": 12_000,
            "context": {"last": 90_000, "max": 130_000, "window": 1_000_000},
            "tools": {"bash": {"calls": 20, "failed": 2}, "task": {"calls": 2, "failed": 0}},
            "jobs": {"background": 1, "outlived": 1, "killed": 1, "failed": 0, "at_once": 2},
            "subagents": [
                {"kind": "explore", "model": "anthropic/claude-haiku-5.5", "ms": 40_000,
                 "requests": 9, "cached": 250_000, "written": 50_000, "output": 3000,
                 "context": {"max": 41_000}, "tools": {"grep": {"calls": 11, "failed": 0}}},
                {"kind": "explore", "model": "anthropic/claude-haiku-5.5", "failed": true,
                 "requests": 1, "input": 5, "output": 5, "context": {"max": 200}},
            ],
        })
    }

    fn uncounted() -> Value {
        json!({"ms": 300_000, "requests": 9, "tools": {"bash": {"calls": 10}}})
    }

    #[test]
    fn a_line_says_what_a_session_took() {
        assert_eq!(
            line(&counted()).unwrap(),
            "5m 12s, 24 requests, 1.3M in (88% cached), 15k out, \
             largest context 130k, 13% of 1.0M, 2 subagents, 2 jobs"
        );
        assert_eq!(line(&uncounted()), None);
        assert_eq!(line(&Value::Null), None);
    }

    #[test]
    fn a_package_is_a_row_a_session_and_their_total() {
        let session = |name: &str, worker: Value, stats: Value| {
            json!({"key": "WP-3", "session": name, "worker": worker,
                   "agent": "uz anthropic/claude-opus-5.6", "stats": stats})
        };
        let answer = json!({"key": "WP-3", "title": "uz work", "sessions": [
            session("20261231-032821", json!("platinum-2"), counted()),
            session("20261230-162327", Value::Null, uncounted()),
        ]});
        let out = package_text(&answer);
        let rows: Vec<Vec<&str>> = out
            .lines()
            .skip(2)
            .take(4)
            .map(|l| l.split_whitespace().collect())
            .collect();
        assert_eq!(rows[0][..4], ["SESSION", "UZ", "MODEL", "TIME"], "{out}");
        assert_eq!(
            rows[1].join(" "),
            "20261231-032821 platinum-2 claude-opus-5.6 5m 12s 24 33 1.3M 88% 15k 130k 2 2"
        );
        assert_eq!(
            rows[2].join(" "),
            "20261230-162327 - claude-opus-5.6 5m 00s 9 10 - - - - 0 -"
        );
        assert_eq!(
            rows[3].join(" "),
            "total 1 uz 10m 12s 33 43 1.3M 88% 15k 130k 2 2"
        );
        for said in [
            "time       3m 20s waiting on the model, 1m 40s running tools\n",
            "tools      bash 30 (2 failed), grep 11, task 2\n",
            "subagents  2 explore on claude-haiku-5.5, 1 failed: 40s, 10 requests, ",
            "largest context 41k\n",
            "jobs       1 started in the background, 1 ran past the timeout, 1 stopped, 2 at once at most\n",
            "not known  the tokens, context and jobs of 1 session: ",
        ] {
            assert!(out.contains(said), "{said}\nin\n{out}");
        }
        let none = package_text(&json!({"key": "WP-4", "title": "t", "sessions": []}));
        assert!(none.contains("No session has worked on it yet"), "{none}");
    }

    #[test]
    fn the_board_has_the_most_tokens_first() {
        let s = |key: &str, stats: Value| json!({"key": key, "session": "s", "stats": stats});
        let answer = json!({"sessions": [s("WP-2", uncounted()), s("WP-3", counted())]});
        let board = json!({"packages": [{"key": "WP-3", "title": "uz work"}]});
        let out = board_text(&answer, &board);
        let lines: Vec<&str> = out.lines().collect();
        assert!(
            lines[1].starts_with("WP-3") && lines[1].ends_with("  uz work"),
            "{out}"
        );
        assert!(lines[2].starts_with("WP-2"), "{out}");
        assert!(lines[3].starts_with("total"), "{out}");
        assert!(board_text(&json!({"sessions": []}), &board).starts_with("No session"));
    }
}
