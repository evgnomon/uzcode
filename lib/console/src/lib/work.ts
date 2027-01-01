// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Work packages (ADR-0005), as the API's /work routes send them, and what
// the board (src/pages/work.tsx) makes of them: the columns, who may do
// what to a package and which columns that takes it to, where its links go,
// what its text names, and how a reorder becomes priorities. No React here,
// so the tests can read it too.

import type { Delivery } from "./document.js";
import { ago } from "./hosts.js";
import { links } from "./links.js";
import type { Budgeted, WorkDay } from "./work-budget.js";
import type { SessionStats } from "./work-stats.js";

/** Where a package is; the board's columns, in this order. */
export type WorkState = "proposal" | "backlog" | "in_progress" | "parked" | "review" | "done" | "dropped";

export const WORK_STATES: readonly WorkState[] = ["proposal", "backlog", "in_progress", "parked", "review", "done", "dropped"];

/** A column's name, and what's in it. */
export const STATE_TEXT: Record<WorkState, { label: string; hint: string }> = {
  proposal: { label: "Proposal", hint: "Drafts, waiting for an approval." },
  backlog: { label: "Backlog", hint: "Approved, waiting their turn; drive takes the project with the highest score." },
  in_progress: { label: "In progress", hint: "A uz is on it now." },
  parked: { label: "Parked", hint: "Drive needs an answer." },
  review: { label: "Review", hint: "Drive finished; accept it or reopen it." },
  done: { label: "Done", hint: "Accepted." },
  dropped: { label: "Dropped", hint: "Given up." },
};

/** A state's colour, the same wherever the state shows: src/index.css has them, one for each theme. */
export const stateColour = (state: WorkState) => `var(--wp-${state})`;

/** A package as GET /work lists it. */
export type WorkPackage = Budgeted & {
  id: number;
  /** `WP-<id>`. */
  key: string;
  title: string;
  /** The title is the body's first line, since nobody gave one yet. */
  auto_title?: boolean;
  body: string;
  /** `owner/name` on the forge: where the work is done; null leaves it to
   * drive to work out from the body. */
  repo: string | null;
  /** What a uz has to have to take it, `kind:name` each: `kube:core`. */
  needs?: string[];
  /** Drive leaves it alone until then, and takes it up by itself after. */
  held_until?: string | null;
  /** What it waits for until then, in a line. */
  held_for?: string | null;
  state: WorkState;
  /** Higher goes first; the older package wins a tie. */
  priority: number;
  created_by: string;
  approved_by: string | null;
  approved_at: string | null;
  /** The sha256 of the body as it was approved. */
  approved_sha: string | null;
  /** The model that drafted it from Forgejo issues (`uz work draft`): its
   * words came from issue text. Null for one a person wrote. */
  drafted_with?: string | null;
  /** The uz that took it last, by the name it gave itself (`uz --drive`
   * on a machine or in a workspace); null for one that gave none. */
  worker?: string | null;
  /** Parked on a question drive asked while it waited in the backlog: the
   * answer goes in its body, and it's approved again. */
  asked_ahead?: boolean;
  /** In progress: when that uz last said it's on it, which it does every
   * minute; null until it does. */
  alive_at?: string | null;
  /** In progress, and its uz has said nothing for minutes: soon the API puts
   * the package back in the backlog. */
  silent?: boolean;
  /** The project it's in, `P-<id>`. */
  project?: string | null;
  /** The package it's a part of, `WP-<id>`. */
  part_of?: string | null;
  /** The latest document it handed in (lib/document.ts); null without one. */
  document?: number | null;
  created_at: string;
  updated_at: string;
};

/** The packages for one result, or one in no project with its parts. */
export type WorkProject = {
  /** `P-<id>`; null for a package in no project. */
  key: string | null;
  title: string;
  /** Unset while nothing in it is approved and open. */
  score?: number;
  /** The score in words, or what it waits for. */
  why: string;
  /** Its packages' keys, first to go first. */
  packages: string[];
  closed: boolean;
};

export type EventKind = "transition" | "update" | "decision" | "answer" | "comment" | "summary" | "edit";

/** One line of a package's log. */
export type WorkEvent = {
  id: number;
  package_id: number;
  kind: EventKind;
  /** Who: a person, or drive's own identity. */
  actor: string;
  body: string;
  /** A decision's options. */
  options: string[] | null;
  from_state: WorkState | null;
  to_state: WorkState | null;
  /** Which uz wrote it, when `actor` is drive. */
  worker?: string | null;
  /** Where an approval was made: `console`, `api-key` or a program's IAM
   * client (`uz-work`). Null for any other event. */
  via?: string | null;
  at: string;
};

export type LinkKind = "forgejo_issue" | "pr" | "commit" | "session" | "package";

export type WorkLink = { kind: LinkKind; target: string; relation: "blocks" | "relates" | null };

/** GET /work/{key}: the package with its log, links and who each person in it is. */
export type WorkDetail = WorkPackage & {
  events: WorkEvent[];
  links: WorkLink[];
  /** What each session on it took, oldest first. */
  sessions?: SessionStats[];
  /** The documents it handed in, the first one first. */
  documents?: Delivery[];
  /** A name for each id the package names. */
  people: Record<string, string>;
  /** In the backlog: what it needs that no running uz has. */
  waits_for?: string[];
  /** The project it's in, and why that goes when it does. */
  in_project?: WorkProject | null;
  /** The open packages it waits for. */
  blockers?: WorkPackage[];
  /** Its parts, and theirs. */
  parts?: WorkPackage[];
};

/** GET /work: the packages and their projects, first to go first; by key what each waits for: other packages, and needs no running uz has; and what today used. */
export type WorkBoard = {
  packages: WorkPackage[];
  projects?: WorkProject[];
  blocked_by?: Record<string, string[]>;
  waits_for?: Record<string, string[]>;
  day?: WorkDay;
};

/** The most words a proposal has, as the API has it. */
export const PROPOSAL_WORDS = 120;

/** How many words `text` has, as the API counts them. */
export const words = (text: string) => text.split(/\s+/).filter(Boolean).length;

/** The parts of a package that are still proposals: approving it approves them too. */
export const proposedParts = (wp: Pick<WorkDetail, "parts">) => (wp.parts ?? []).filter((p) => p.state === "proposal");

/** Why a package can't be approved: it, or a part that goes with it, has no text. Null when it can. */
export function unapprovable(wp: Pick<WorkDetail, "key" | "body" | "parts">): string | null {
  const empty = [wp, ...proposedParts(wp)].find((p) => !p.body.trim());
  if (!empty) return null;
  const which = empty === wp ? wp.key : `${empty.key}, a part of it,`;
  return `${which} has no text, so it can't be approved: nothing says what drive is to do. Give it a text with uz work edit ${empty.key}, or drop it.`;
}

/** A package in its project, as deep as it's a part of others there. */
export type ProjectRow = { wp: WorkPackage; depth: number };

/** The board by result: each project, in the API's order, with its packages, each followed by its parts. */
export function byProject(packages: WorkPackage[], projects: WorkProject[]): { project: WorkProject; rows: ProjectRow[] }[] {
  const all = new Map(packages.map((p) => [p.key, p]));
  return projects.flatMap((project) => {
    const own = project.packages.flatMap((k) => all.get(k) ?? []);
    const keys = new Set(own.map((p) => p.key));
    const rows: ProjectRow[] = [];
    const add = (wp: WorkPackage, depth: number) => {
      if (rows.some((r) => r.wp === wp)) return;
      rows.push({ wp, depth });
      for (const part of own) if (part.part_of === wp.key) add(part, depth + 1);
    };
    for (const p of own) if (!p.part_of || !keys.has(p.part_of)) add(p, 0);
    return rows.length > 0 ? [{ project, rows }] : [];
  });
}

/** Until when a package waits, and for what; null once that time has come, or when it's over. */
export function heldOf(wp: Pick<WorkPackage, "held_until" | "held_for" | "state">, now = Date.now()): { until: Date; what: string } | null {
  if (!wp.held_until || wp.state === "done" || wp.state === "dropped") return null;
  const until = new Date(wp.held_until);
  return until.getTime() > now ? { until, what: wp.held_for ?? "" } : null;
}

/** What a need is, for whoever types one. */
export const NEEDS_HINT = "kube:core, secret:cloudflare, tool:podman, arch:arm64, os:windows, hw:yubikey";

/** The needs typed as `text`, with commas or spaces between, as the API keeps them; null when one isn't kind:name. */
export function parseNeeds(text: string): string[] | null {
  const needs = [...new Set(text.toLowerCase().split(/[\s,]+/).filter(Boolean))].sort();
  return needs.every((n) => /^(kube|secret|tool|arch|os|hw):[a-z0-9._+-]{1,64}$/.test(n)) ? needs : null;
}

/** The board's page, and one package's. */
export const workHref = (key?: string) => (key ? `/work?wp=${encodeURIComponent(key)}` : "/work");

/** The states by result shows until others are picked: all but what's over. */
export const OPEN_STATES: readonly WorkState[] = WORK_STATES.filter((s) => s !== "done" && s !== "dropped");

/** What {@link BoardFilter} has for the packages in no project. */
export const NO_PROJECT = "none";

/**
 * What the board shows: a column per state, or the packages by the result
 * they're for, in these states; of one project (`P-<id>` or
 * {@link NO_PROJECT}) or, null, of every one.
 */
export type BoardFilter = { view: "state" | "result"; states: readonly WorkState[]; project: string | null };

/** The filter the board's query has: `view=result&show=review,done&project=P-1`; by state when it names no view. */
export function boardFilter(query: URLSearchParams): BoardFilter {
  const view = query.get("view");
  const show = query.get("show")?.split(",");
  const project = query.get("project") ?? "";
  return {
    // Only by result picks states.
    view: view === "result" || (!view && show) ? "result" : "state",
    states: show ? WORK_STATES.filter((s) => show.includes(s)) : OPEN_STATES,
    project: project === NO_PROJECT || /^P-[1-9][0-9]{0,17}$/.test(project) ? project : null,
  };
}

/** The board with `filter`, which {@link boardFilter} reads back; the states are by result's alone. */
export function filterHref({ view, states, project }: BoardFilter): string {
  const show = WORK_STATES.filter((s) => states.includes(s)).join(",");
  const byResult = view === "result" ? ["view=result", ...(show === OPEN_STATES.join(",") ? [] : [`show=${show}`])] : [];
  const query = [...byResult, ...(project ? [`project=${project}`] : [])];
  return query.length > 0 ? `/work?${query.join("&")}` : "/work";
}

/** The projects a filter's `project` leaves. */
export const ofProject = (projects: WorkProject[], project: string | null) => (project ? projects.filter((p) => (p.key ?? NO_PROJECT) === project) : projects);

/** One line of the project picker; `value` is a {@link BoardFilter}'s project. */
export type ProjectOption = { value: string | null; key: string; title: string; closed: boolean };

/** What the project picker offers for what's typed: every word of it is in the project's key or title, in any case; with nothing typed, all. */
export function projectOptions(projects: WorkProject[], typed: string): ProjectOption[] {
  const all: ProjectOption[] = [
    { value: null, key: "", title: "Every project", closed: false },
    ...projects.flatMap((p) => (p.key ? [{ value: p.key, key: p.key, title: p.title, closed: p.closed }] : [])),
    ...(projects.some((p) => !p.key) ? [{ value: NO_PROJECT, key: "", title: "In no project", closed: false }] : []),
  ];
  const wanted = typed.toLowerCase().split(/\s+/).filter(Boolean);
  return all.filter((o) => wanted.every((w) => `${o.key} ${o.title}`.toLowerCase().includes(w)));
}

/** Whether the board's query names a package, checked: `WP-N`, else null. */
export function packageKey(query: URLSearchParams): string | null {
  const key = query.get("wp") ?? "";
  return /^WP-[1-9][0-9]{0,17}$/.test(key) ? key : null;
}

/** The packages of each column, as the API orders them: first to go first. */
export function columns(packages: WorkPackage[]): Record<WorkState, WorkPackage[]> {
  const out = Object.fromEntries(WORK_STATES.map((s) => [s, [] as WorkPackage[]])) as Record<WorkState, WorkPackage[]>;
  for (const p of [...packages].sort(firstFirst)) out[p.state]?.push(p);
  return out;
}

/** Priority, higher first, then the older (lower id) first, as the API has it. */
export const firstFirst = (a: Pick<WorkPackage, "priority" | "id">, b: Pick<WorkPackage, "priority" | "id">) =>
  b.priority - a.priority || a.id - b.id;

/**
 * The uz whose work a package is: the one on it while it's in progress, the
 * one that handed it in while it's in review. Elsewhere it's nobody's, as
 * any uz may take it next.
 */
export const workerOf = (p: Pick<WorkPackage, "state" | "worker">): string | null =>
  p.state === "in_progress" || p.state === "review" ? (p.worker ?? null) : null;

/** The last sign of life of the uz on a package, in words; null when it's on none, or gave none yet. */
export function lifeText(p: Pick<WorkPackage, "state" | "alive_at" | "silent">, now = Date.now()): string | null {
  if (p.state !== "in_progress" || !p.alive_at) return null;
  const at = ago(Date.parse(p.alive_at) / 1000, now / 1000);
  return p.silent ? `gone silent, last heard of ${at}` : `heard of ${at}`;
}

/** The columns a person reorders: what's still waiting for its turn. */
export const REORDERED: readonly WorkState[] = ["proposal", "backlog", "parked"];

/**
 * The priorities that move the package at `from` in `column` (ordered as
 * {@link columns} has it) to `to`: one change when one can do it, else the
 * column renumbered from its length down, leaving out what stays as it is.
 */
export function reorder(column: Pick<WorkPackage, "key" | "id" | "priority">[], from: number, to: number): { key: string; priority: number }[] {
  if (from === to || !column[from] || to < 0 || to >= column.length) return [];
  const moved = column[from]!;
  const order = column.filter((_, i) => i !== from);
  order.splice(to, 0, moved);
  const above = order[to - 1];
  const below = order[to + 1];
  // After `a` in the order: a lower priority, or as high and younger.
  const after = (p: number, a: { priority: number; id: number }) => p < a.priority || (p === a.priority && moved.id > a.id);
  const before = (p: number, b: { priority: number; id: number }) => p > b.priority || (p === b.priority && moved.id < b.id);
  const hi = above ? above.priority : (below?.priority ?? 0) + 1;
  const lo = below ? below.priority : (above?.priority ?? 0) - 1;
  for (let p = hi; p >= lo; p--) {
    if ((!above || after(p, above)) && (!below || before(p, below))) return [{ key: moved.key, priority: p }];
  }
  return order
    .map((p, i) => ({ key: p.key, priority: order.length - i, was: p.priority }))
    .filter((p) => p.priority !== p.was)
    .map(({ key, priority }) => ({ key, priority }));
}

/** What someone may do to a package, by the permissions they hold and where it is. */
export type Moves = {
  approve: boolean;
  drop: boolean;
  plan: boolean;
  answer: boolean;
  accept: boolean;
  comment: boolean;
};

export function moves(state: WorkState, permissions: readonly string[] | undefined): Moves {
  const holds = (p: string) => Boolean(permissions?.includes(p));
  const open = state !== "done" && state !== "dropped";
  return {
    approve: holds("work.approve") && state === "proposal",
    drop: holds("work.approve") && open,
    plan: holds("work.plan") && open,
    answer: holds("work.answer") && state === "parked",
    accept: holds("work.accept") && state === "review",
    comment: holds("work.answer") && open,
  };
}

/**
 * What moving a package to another column does, by the route it goes
 * through; `order` is its place within the backlog (`plan`).
 */
export type MoveAct = "approve" | "answer" | "reopen" | "accept" | "drop" | "order";

/**
 * The columns a person may move a package in `state` to, by the permissions
 * they hold, and what each move does. In progress, parked and review are
 * drive's alone, so nothing goes there. Answering takes a package back to
 * the backlog, or, when drive asked before its turn (`askedAhead`), back to
 * be approved again.
 */
export function movesTo(state: WorkState, permissions: readonly string[] | undefined, askedAhead = false): Partial<Record<WorkState, MoveAct>> {
  const may = moves(state, permissions);
  const to: Partial<Record<WorkState, MoveAct>> = {};
  if (may.approve) to.backlog = "approve";
  if (may.answer) to[askedAhead ? "proposal" : "backlog"] = "answer";
  if (may.plan && state === "backlog") to.backlog = "order";
  if (may.accept) {
    to.backlog = "reopen";
    to.done = "accept";
  }
  if (may.drop) to.dropped = "drop";
  return to;
}

/**
 * Where the card at `from` ends up when it's dropped in the gap before the
 * card at `gap` (the column's length: after the last), for {@link reorder}.
 */
export const droppedAt = (from: number, gap: number) => (gap > from ? gap - 1 : gap);

/** The last event of `kind`: a parked package's question, a review's summary. */
export function lastOf(events: WorkEvent[], kind: EventKind): WorkEvent | null {
  for (let i = events.length - 1; i >= 0; i--) if (events[i]!.kind === kind) return events[i]!;
  return null;
}

/** Where a link goes on `forge`, where the work is, or here; null for a session, which lives on the machine it ran on. */
export function linkHref(link: WorkLink, forge = links().forge): string | null {
  const t = link.target;
  switch (link.kind) {
    case "forgejo_issue":
    case "pr": {
      const [repo, n] = t.split("#", 2);
      return repo && n ? `${forge}/${repo}/${link.kind === "pr" ? "pulls" : "issues"}/${n}` : null;
    }
    case "commit": {
      const [repo, sha] = t.split("@", 2);
      return repo && sha ? `${forge}/${repo}/commit/${sha}` : null;
    }
    case "package":
      return workHref(t);
    default:
      return null;
  }
}

/** A piece of a package's text: as it is, or a link to what it names. */
export type TextPiece = string | { text: string; href: string };

// A URL; owner/name#N; owner/name@sha; WP-N; a bare #N. Tried in this order
// at each place, so what's inside a URL is the URL's. Each starts and ends
// where a word does: a/b/c#1, xWP-1 and #12ab name nothing.
const NAMED = new RegExp(
  [
    String.raw`(?<!\w)(?<url>https?:\/\/[^\s<>"\u0060]+)`,
    String.raw`(?<![\w.\/@-])(?<repo>\w[\w.-]*\/\w[\w.-]*)(?:#(?<issue>[1-9]\d{0,17})|@(?<sha>[0-9a-f]{7,64}))(?!\w)`,
    String.raw`(?<![\w-])(?<key>WP-[1-9]\d{0,17})(?!\w)`,
    String.raw`(?<![\w&#])#(?<own>[1-9]\d{0,17})(?!\w)`,
  ].join("|"),
  "gi",
);

/** `url` without the punctuation of the sentence it's in: a full stop, or a bracket it didn't open. */
function trimUrl(url: string): string {
  const open: Record<string, string> = { ")": "(", "]": "[", "}": "{" };
  const count = new Map<string, number>();
  for (const c of url) count.set(c, (count.get(c) ?? 0) + 1);
  let end = url.length;
  for (; end > 0; end--) {
    const c = url[end - 1]!;
    if (open[c]) {
      if ((count.get(c) ?? 0) <= (count.get(open[c]) ?? 0)) break;
      count.set(c, count.get(c)! - 1);
    } else if (!".,;:!?'*_\u2019\u201d\u2026".includes(c)) break;
  }
  return url.slice(0, end);
}

/**
 * A package's text in pieces, what it names made links: owner/name#N to the
 * issue or PR, owner/name@sha to the commit, WP-N to the package's page, a
 * bare #N to the issue in `repo` (the package's own, if any), a URL to itself. The
 * pieces' text put together is `text`, whatever is in it: it's only ever
 * shown as text, never read as HTML or markdown.
 */
export function textPieces(text: string, repo: string | null, forge = links().forge): TextPiece[] {
  const out: TextPiece[] = [];
  let at = 0;
  for (const m of text.matchAll(NAMED)) {
    const g = m.groups!;
    let named = m[0];
    let href: string | null = null;
    if (g.url) {
      named = trimUrl(named);
      href = URL.canParse(named) ? named : null;
    } else if (g.issue) href = linkHref({ kind: "forgejo_issue", target: named, relation: null }, forge);
    else if (g.sha) href = linkHref({ kind: "commit", target: named, relation: null }, forge);
    // Any case is matched, for a URL's or a sha's sake; a key is WP-N.
    else if (g.key) href = named.startsWith("WP-") ? linkHref({ kind: "package", target: named, relation: null }, forge) : null;
    else if (g.own && repo && isRepo(repo)) href = linkHref({ kind: "forgejo_issue", target: `${repo}${named}`, relation: null }, forge);
    if (!href) continue;
    if (m.index > at) out.push(text.slice(at, m.index));
    out.push({ text: named, href });
    at = m.index + named.length;
  }
  if (at < text.length) out.push(text.slice(at));
  return out;
}

/** What a link reads as: "Issue", "Commit", "Blocks", ... */
export function linkLabel(link: WorkLink): string {
  if (link.kind === "package") return link.relation === "blocks" ? "Blocks" : "Relates to";
  return { forgejo_issue: "Issue", pr: "Pull request", commit: "Commit", session: "Session" }[link.kind];
}

/** A link's target as shown: a commit's sha shortened. */
export function linkText(link: WorkLink): string {
  if (link.kind !== "commit") return link.target;
  const [repo, sha = ""] = link.target.split("@", 2);
  return `${repo}@${sha.slice(0, 10)}`;
}

/** Where an approval was made, as the log says it. */
function viaText(via: string | null | undefined): string {
  if (!via) return "";
  if (via === "console") return " on the console";
  if (via === "api-key") return " with an API key";
  return ` with ${via === "uz-work" ? "uz work" : via}`;
}

/** What a line of the log says happened, before its body. */
export function eventText(e: WorkEvent): string {
  const moved = e.to_state ? STATE_TEXT[e.to_state].label.toLowerCase() : "";
  switch (e.kind) {
    case "transition":
      if (!e.from_state) return "proposed it";
      if (e.to_state === "backlog" && e.from_state === "proposal") return `approved it${viaText(e.via)}`;
      if (e.to_state === "in_progress" && e.from_state === "backlog") return "started it";
      if (e.to_state === "backlog" && e.from_state === "in_progress") return "handed it back";
      if (e.to_state === "done") return "accepted it";
      if (e.to_state === "dropped") return "dropped it";
      return `moved it to ${moved}`;
    case "decision":
      return "parked it, asking";
    case "answer":
      if (e.to_state === "proposal") return "answered, back to be approved with the answer in it";
      return e.from_state === "review" ? "reopened it" : "answered";
    case "comment":
      return "commented";
    case "summary":
      return "handed it in for review";
    case "update":
      // Its turn ended early, or its uz went silent; its body says how.
      return e.to_state === "backlog" ? "put it back in the backlog" : "said";
    case "edit":
      return e.to_state && e.from_state !== e.to_state ? `edited it, back to ${moved}` : "edited it";
  }
}

/** A name for `id`, from the package's people, else the start of the id. */
export const personName = (people: Record<string, string>, id: string | null) => (id ? (people[id] ?? id.slice(0, 8)) : "someone");

/** The sha256 of `text` in hex, as an approval pins a body (the API checks it's the body it has). */
export async function sha256(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Whether `repo` looks like `owner/name`, as the API wants it. */
export const isRepo = (repo: string) => /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo.trim());
