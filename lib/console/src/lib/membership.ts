// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Membership as the console shows it (ADR-0003): a 7-day trial, then paid,
// or waived. With none, the pages that use the API (hosts, groups,
// workspaces) are locked and send you to the account page to upgrade;
// your hosts keep running all the same. The API decides; this only shows it.

/** `GET /account`'s `membership`. */
export type MembershipState = "trial" | "paid" | "waived" | "none";
export interface Membership {
  state: MembershipState;
  /** When it ends, or ended; null when waived or never held. */
  until: string | null;
}

/** Where a locked page sends you: the account page, saying what happened. */
export const UPGRADE = "/account?upgrade=1";

/** The pages that need a membership; the rest are for anyone logged in. */
export const LOCKED_PAGES = ["/hosts", "/groups", "/workspaces"];

/**
 * Whether the pages that need a membership are locked: only when the API
 * says there is none. An API from before memberships says nothing, and
 * nothing is locked then (the API still answers 403 where it must).
 */
export const locked = (m: Membership | null | undefined): boolean => m?.state === "none";

/** Whether `path` (no query) is locked for someone with `m`. */
export const lockedPage = (path: string, m: Membership | null | undefined): boolean => locked(m) && LOCKED_PAGES.includes(path);

const DAY_MS = 24 * 60 * 60 * 1000;

/** Whole days left until `until`, a part of a day counting as one; 0 once it's past. */
export function daysLeft(until: string, now: Date = new Date()): number {
  const ms = Date.parse(until) - now.getTime();
  if (Number.isNaN(ms) || ms <= 0) return 0;
  return Math.ceil(ms / DAY_MS);
}

/** "1 day", "3 days". */
export const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

/** What the trial bar says, or null when there's no trial to show (paid, waived, none). */
export function trialNote(m: Membership | null | undefined, now: Date = new Date()): string | null {
  if (m?.state !== "trial" || !m.until) return null;
  const days = daysLeft(m.until, now);
  const left = days <= 1 ? "Less than a day left in your trial" : `${plural(days, "day")} left in your trial`;
  return `${left}. Hosts, groups and workspaces stop when it does; your hosts keep running.`;
}
