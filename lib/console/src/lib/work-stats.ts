// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// What the sessions on a work package took: uz counts as it works
// (lib/uz/src/chat/stats.rs), the API gives the counts back with the
// package, and here they're added up for its page. A session's subagents are
// counted apart from it, so every total takes them in, except the context,
// which is the biggest of the sessions' own. `uz work stats` adds up the
// same way (lib/uz/src/work/stats.rs).

type Tools = Record<string, { calls?: number; failed?: number }>;

/** What a session or a subagent counted; one from before uz counted tokens has no `output`. */
export type Counts = {
  ms?: number;
  model_ms?: number;
  tool_ms?: number;
  requests?: number;
  /** The prompts' tokens: read in full, from the cache, and written to it. */
  input?: number;
  cached?: number;
  written?: number;
  output?: number;
  context?: { last?: number; max?: number; window?: number };
  compactions?: number;
  tools?: Tools;
};

export type Subagent = Counts & { kind?: string; model?: string; failed?: boolean };

export type SessionStats = {
  session: string;
  /** `uz <model>`. */
  agent: string;
  /** Which uz ran it. */
  worker: string | null;
  created_at: string;
  stats: Counts & {
    started?: string;
    jobs?: { background?: number; outlived?: number; killed?: number; failed?: number; at_once?: number };
    subagents?: Subagent[];
  };
};

/** Subagents of a kind on a model, together. */
export type Kind = { name: string; count: number; failed: number; requests: number; input: number; output: number; context: number };

export type Took = {
  sessions: number;
  /** The sessions whose tokens nobody counted. */
  uncounted: number;
  ms: number;
  modelMs: number;
  toolMs: number;
  requests: number;
  input: number;
  cached: number;
  output: number;
  context: number;
  window: number;
  compactions: number;
  calls: number;
  failedCalls: number;
  /** Each tool's calls, the most called first. */
  tools: { name: string; calls: number; failed: number }[];
  subagents: number;
  kinds: Kind[];
  jobs: { all: number; background: number; outlived: number; killed: number; failed: number; atOnce: number };
};

/** A model without its maker's name, or the `uz` before it. */
export const shortModel = (agent: string) => agent.split(/[/ ]/).pop() || agent;

/** What `sessions` took together. */
export function took(sessions: Pick<SessionStats, "stats">[]): Took {
  const out: Took = {
    sessions: sessions.length,
    uncounted: 0,
    ms: 0,
    modelMs: 0,
    toolMs: 0,
    requests: 0,
    input: 0,
    cached: 0,
    output: 0,
    context: 0,
    window: 0,
    compactions: 0,
    calls: 0,
    failedCalls: 0,
    tools: [],
    subagents: 0,
    kinds: [],
    jobs: { all: 0, background: 0, outlived: 0, killed: 0, failed: 0, atOnce: 0 },
  };
  const tools = new Map<string, { calls: number; failed: number }>();
  const kinds = new Map<string, Kind>();
  const prompts = (c: Counts) => (c.input ?? 0) + (c.cached ?? 0) + (c.written ?? 0);
  const count = (c: Counts) => {
    out.requests += c.requests ?? 0;
    out.input += prompts(c);
    out.cached += c.cached ?? 0;
    out.output += c.output ?? 0;
    out.compactions += c.compactions ?? 0;
    for (const [name, t] of Object.entries(c.tools ?? {})) {
      const tool = tools.get(name) ?? { calls: 0, failed: 0 };
      tool.calls += t.calls ?? 0;
      tool.failed += t.failed ?? 0;
      tools.set(name, tool);
    }
  };
  for (const { stats: s } of sessions) {
    out.ms += s.ms ?? 0;
    out.modelMs += s.model_ms ?? 0;
    out.toolMs += s.tool_ms ?? 0;
    count(s);
    if ((s.context?.max ?? 0) > out.context) {
      out.context = s.context?.max ?? 0;
      out.window = s.context?.window ?? 0;
    }
    if (s.output === undefined) {
      out.uncounted++;
      // Its messages still tell how many it handed off.
      out.subagents += s.tools?.task?.calls ?? 0;
    }
    const j = s.jobs ?? {};
    out.jobs.background += j.background ?? 0;
    out.jobs.outlived += j.outlived ?? 0;
    out.jobs.killed += j.killed ?? 0;
    out.jobs.failed += j.failed ?? 0;
    out.jobs.atOnce = Math.max(out.jobs.atOnce, j.at_once ?? 0);
    for (const sub of s.subagents ?? []) {
      out.subagents++;
      count(sub);
      const name = `${sub.kind ?? "task"} on ${shortModel(sub.model ?? "?")}`;
      const kind = kinds.get(name) ?? { name, count: 0, failed: 0, requests: 0, input: 0, output: 0, context: 0 };
      kind.count++;
      kind.failed += sub.failed ? 1 : 0;
      kind.requests += sub.requests ?? 0;
      kind.input += prompts(sub);
      kind.output += sub.output ?? 0;
      kind.context = Math.max(kind.context, sub.context?.max ?? 0);
      kinds.set(name, kind);
    }
  }
  out.jobs.all = out.jobs.background + out.jobs.outlived;
  out.tools = [...tools].map(([name, t]) => ({ name, ...t })).sort((a, b) => b.calls - a.calls || a.name.localeCompare(b.name));
  out.kinds = [...kinds.values()].sort((a, b) => a.name.localeCompare(b.name));
  for (const t of out.tools) {
    out.calls += t.calls;
    out.failedCalls += t.failed;
  }
  return out;
}

/** Whether any of it had its tokens counted. */
export const counted = (t: Took) => t.sessions > t.uncounted;

/** A token count as a glance takes it: 950, 2.1k, 12k, 1.3M. */
export function tokens(n: number): string {
  if (n < 1000) return String(n);
  if (n < 10_000) return `${(n / 1000).toFixed(1)}k`;
  if (n < 1_000_000) return `${Math.floor(n / 1000)}k`;
  return `${(n / 1_000_000).toFixed(1)}M`;
}

/** "42s", "5m 12s", "1h 04m". */
export function spell(ms: number): string {
  const s = Math.floor(ms / 1000);
  const two = (n: number) => String(n).padStart(2, "0");
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${two(s % 60)}s`;
  return `${Math.floor(s / 3600)}h ${two(Math.floor((s % 3600) / 60))}m`;
}

/** `part` of `whole` in whole percents; 0 of nothing. */
export const percent = (part: number, whole: number) => (whole > 0 ? Math.floor((100 * part) / whole) : 0);
