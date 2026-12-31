// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// What a work package may use before drive parks it, and what all of them
// may use in a day (ADR-0005): the API keeps milliseconds and tokens
// (lib/api/src/work/budgets.rs), people read and type 1h 30m and 5M, the way
// `uz work budget` takes them.

import { spell, tokens } from "./work-stats.js";

/** Working time in milliseconds and tokens; null is no limit on that one. */
export type Budget = { ms: number | null; tokens: number | null };

/** The amounts of a package, as GET /work has them; an older API sends none. */
export type Budgeted = {
  budget_ms?: number | null;
  budget_tokens?: number | null;
  /** All its turns together. */
  used_ms?: number;
  used_tokens?: number;
  /** Of the budget it's on; below nothing when a turn ran past it. */
  left_ms?: number | null;
  left_tokens?: number | null;
  /** `asked`: parked past its budget. `split`: someone said to split the rest. */
  over_budget?: "asked" | "split" | null;
};

/** What today used, and what a day may. */
export type WorkDay = {
  day: string;
  used_ms: number;
  used_tokens: number;
  limit_ms: number | null;
  limit_tokens: number | null;
  /** The limit is reached: no new package until `ends_at`. */
  paused: boolean;
  ends_at: string;
  zone: string;
};

/** Both amounts in words, those there are: "2h 00m or 5.0M tokens"; "" for neither. */
export function amounts(ms: number | null | undefined, count: number | null | undefined, join: string): string {
  const said: string[] = [];
  if (typeof ms === "number") said.push(spell(Math.max(0, ms)));
  if (typeof count === "number") said.push(`${tokens(Math.max(0, count))} tokens`);
  return said.join(join);
}

/** A package's use against its budget: "1h 12m and 23.4M tokens of 2h 00m"; "" from an older API. */
export function usedText(p: Budgeted): string {
  const budget = amounts(p.budget_ms, p.budget_tokens, " or ");
  return budget && `${amounts(p.used_ms ?? 0, p.used_tokens ?? 0, " and ")} used, ${amounts(p.left_ms, p.left_tokens, " and ")} left of ${budget}`;
}

/** What today used, of what: "3h 05m and 60.2M tokens of 8h 00m". */
export function dayText(day: WorkDay): string {
  const limit = amounts(day.limit_ms, day.limit_tokens, " or ");
  return `${amounts(day.used_ms, day.used_tokens, " and ")}${limit ? ` of ${limit}` : ", with no limit"}`;
}

/** An amount as it's typed back into its box: 5400000 is "1h30m". */
export function typedTime(ms: number | null | undefined): string {
  if (typeof ms !== "number") return "";
  const s = Math.floor(ms / 1000);
  return (
    [
      [Math.floor(s / 3600), "h"],
      [Math.floor(s / 60) % 60, "m"],
      [s % 60, "s"],
    ] as const
  )
    .filter(([n]) => n > 0)
    .map(([n, unit]) => `${n}${unit}`)
    .join("");
}

export function typedTokens(count: number | null | undefined): string {
  if (typeof count !== "number") return "";
  if (count % 100_000 === 0) return `${count / 1_000_000}M`;
  return count % 1000 === 0 ? `${count / 1000}k` : String(count);
}

/** "2h", "90m", "1h 30m" in milliseconds; null for nothing typed, undefined when it's no time. */
export function parseTime(text: string): number | null | undefined {
  const t = text.toLowerCase().replace(/\s+/g, "");
  if (!t) return null;
  if (!/^(\d{1,9}[hms])+$/.test(t)) return undefined;
  const unit = { h: 3_600_000, m: 60_000, s: 1000 };
  let ms = 0;
  for (const [, n, u] of t.matchAll(/(\d+)([hms])/g)) ms += Number(n) * unit[u as keyof typeof unit];
  return ms > 0 && Number.isSafeInteger(ms) ? ms : undefined;
}

/** "5M", "500k", "200000" as a count; null for nothing typed, undefined when it's none. */
export function parseTokens(text: string): number | null | undefined {
  const t = text.trim().toLowerCase();
  if (!t) return null;
  const m = /^(\d+(?:\.\d+)?)([mk]?)$/.exec(t);
  if (!m) return undefined;
  const n = Math.round(Number(m[1]) * { m: 1_000_000, k: 1000, "": 1 }[m[2] as "m" | "k" | ""]);
  return n >= 1 && n <= 1e15 ? n : undefined;
}
