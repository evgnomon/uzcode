// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What a session took: its requests and their tokens, how big its context
//! got, the tools it called, its jobs, its subagents and the time it all
//! took. It is saved in the session's file as `stats`, so a session taken up
//! again counts on, and `uz --drive` puts it on the work package with the
//! session: `uz work stats` and the package's page on the board show it.
//!
//! A subagent counts in a [`Stats`] of its own, listed under the session's:
//! the session's own counts leave it out, and whoever shows a total adds it.
//! Only counts and names go in, nothing of what was said.

use super::*;
use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicU64;

/// The most of a tool's name that's kept: a model may make one up.
const NAME_CHARS: usize = 40;

#[derive(Default, Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Stats {
    /// The time its turns took, in milliseconds, and how much of it went to
    /// waiting on the model and to running tools.
    pub ms: u64,
    pub model_ms: u64,
    pub tool_ms: u64,
    /// The requests made to the model, and their tokens as [`Tokens`] has
    /// them: read in full, from the cache, written to it, and the reply's.
    pub requests: u64,
    pub input: u64,
    pub cached: u64,
    pub written: u64,
    pub output: u64,
    pub context: Context,
    /// How often the conversation was summed up to make room.
    pub compactions: u64,
    /// Each tool called, by name.
    pub tools: BTreeMap<String, Calls>,
    #[serde(skip_serializing_if = "Jobs::none")]
    pub jobs: Jobs,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subagents: Vec<Sub>,
    /// `ms` when the turn being worked on started.
    #[serde(skip)]
    before: u64,
}

/// The tokens of one request's whole prompt: the last one's, the biggest
/// one's, and what the model takes at most, when that's known.
#[derive(Default, Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Context {
    pub last: u64,
    pub max: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window: Option<u64>,
}

#[derive(Default, Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Calls {
    pub calls: u64,
    pub failed: u64,
}

/// The commands that ran beside the conversation.
#[derive(Default, Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Jobs {
    /// Started in the background.
    pub background: u64,
    /// Still running when their timeout was over.
    pub outlived: u64,
    /// Stopped with `job_kill`.
    pub killed: u64,
    /// Ended by themselves with an error.
    pub failed: u64,
    /// The most that ran at once.
    pub at_once: u64,
}

impl Jobs {
    fn none(&self) -> bool {
        *self == Jobs::default()
    }
}

/// One subagent.
#[derive(Default, Debug, PartialEq, Clone, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Sub {
    /// `explore`, `run`, ...
    pub kind: String,
    pub model: String,
    /// It failed, or ran out of requests without an answer.
    pub failed: bool,
    #[serde(flatten)]
    pub stats: Stats,
}

/// The tokens of every request this process made, its subagents' too, as
/// they come in: a package's budget is held against it while a turn runs.
static ALL_TOKENS: AtomicU64 = AtomicU64::new(0);

/// The tokens this process has used so far.
pub(super) fn tokens() -> u64 {
    ALL_TOKENS.load(Ordering::Relaxed)
}

/// `since` until now, in milliseconds.
pub(super) fn ms(since: Instant) -> u64 {
    since.elapsed().as_millis() as u64
}

/// Whether a command's status, the start of its tool output, is an error.
pub(super) fn bad_status(output: &str) -> bool {
    match output.strip_prefix("exit status: ") {
        Some(code) => !code.starts_with('0'),
        None => output.starts_with("signal: "),
    }
}

impl Stats {
    /// A turn starts.
    pub fn begin(&mut self) {
        self.before = self.ms;
    }

    /// The turn that started at `since` got this far.
    pub fn tick(&mut self, since: Instant) {
        self.ms = self.before + ms(since);
    }

    /// A request on the conversation, with the `usage` its reply came with.
    pub fn reply(&mut self, usage: Option<&Value>) {
        self.bill(usage);
        let prompt = usage.and_then(|u| u["prompt_tokens"].as_u64());
        if let Some(prompt) = prompt {
            self.context.last = prompt;
            self.context.max = self.context.max.max(prompt);
        }
    }

    /// A request beside the conversation, like the one a compaction makes:
    /// its tokens count, its prompt isn't the context.
    pub fn bill(&mut self, usage: Option<&Value>) {
        self.requests += 1;
        let Some(usage) = usage else {
            return;
        };
        let mut tokens = Tokens::default();
        tokens.add(usage);
        self.input += tokens.input;
        self.cached += tokens.cached;
        self.written += tokens.written;
        self.output += tokens.output;
        let all = tokens.input + tokens.cached + tokens.written + tokens.output;
        ALL_TOKENS.fetch_add(all, Ordering::Relaxed);
    }

    /// A tool ran, and gave back `output`.
    pub fn tool(&mut self, name: &str, output: &str) {
        let name: String = name.chars().take(NAME_CHARS).collect();
        // A stopped job's signal is what job_kill was for.
        let status = matches!(name.as_str(), "bash" | "job_output") && bad_status(output);
        let calls = self.tools.entry(name).or_default();
        calls.calls += 1;
        calls.failed += u64::from(status || output.starts_with("error: "));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_counts_requests_context_and_tools() {
        let usage = |prompt: u64| {
            json!({"prompt_tokens": prompt, "completion_tokens": 40,
                "prompt_tokens_details": {"cached_tokens": 1000, "cache_write_tokens": 300}})
        };
        let mut stats = Stats::default();
        stats.reply(Some(&usage(9000)));
        stats.reply(Some(&usage(1500)));
        stats.bill(Some(&usage(20_000)));
        stats.reply(None);
        assert_eq!(stats.requests, 4);
        assert_eq!(stats.context.max, 9000, "a summary's prompt is no context");
        assert_eq!(stats.context.last, 1500);
        assert_eq!(
            (stats.cached, stats.written, stats.output),
            (3000, 900, 120)
        );
        assert_eq!(stats.input, 7700 + 200 + 18_700);

        stats.tool("bash", "exit status: 0\noutput:\n");
        stats.tool("bash", "exit status: 101\noutput:\n");
        stats.tool("bash", "still running as job 1\noutput:\n");
        stats.tool("job_kill", "signal: 15 (SIGTERM)\noutput:\n");
        stats.tool("read_file", "error: no such file");
        let calls = |name: &str| (stats.tools[name].calls, stats.tools[name].failed);
        assert_eq!(calls("bash"), (3, 1));
        assert_eq!(calls("job_kill"), (1, 0));
        assert_eq!(calls("read_file"), (1, 1));
    }

    #[test]
    fn a_saved_one_reads_back_and_an_older_file_has_none() {
        let mut stats = Stats::default();
        stats.reply(Some(&json!({"prompt_tokens": 10, "completion_tokens": 2})));
        stats.jobs.background = 1;
        stats.subagents.push(Sub {
            kind: "explore".into(),
            model: "m".into(),
            failed: false,
            stats: Stats {
                requests: 3,
                ..Stats::default()
            },
        });
        let saved = serde_json::to_value(&stats).unwrap();
        assert_eq!(saved["subagents"][0]["kind"], "explore");
        assert_eq!(saved["subagents"][0]["requests"], 3);
        assert_eq!(serde_json::from_value::<Stats>(saved).unwrap(), stats);
        assert_eq!(
            serde_json::from_value::<Stats>(json!({})).unwrap(),
            Stats::default()
        );
    }
}
