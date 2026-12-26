// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Work packages (ADR-0005), as the API's /work routes send them, and what
// the board (src/pages/work.tsx) makes of them: the columns, who may do
// what to a package, where its links go and how a reorder becomes
// priorities. No React here, so the tests can read it too.

/** Where a package is; the board's columns, in this order. */
export type WorkState = "proposal" | "backlog" | "in_progress" | "parked" | "review" | "done" | "dropped";

export const WORK_STATES: readonly WorkState[] = ["proposal", "backlog", "in_progress", "parked", "review", "done", "dropped"];

/** A column's name, and what's in it. */
export const STATE_TEXT: Record<WorkState, { label: string; hint: string }> = {
  proposal: { label: "Proposal", hint: "Drafts, waiting for an approval." },
  backlog: { label: "Backlog", hint: "Approved, waiting their turn; drive takes the top one." },
  in_progress: { label: "In progress", hint: "Drive is on it." },
  parked: { label: "Parked", hint: "Drive needs an answer." },
  review: { label: "Review", hint: "Drive finished; accept it or reopen it." },
  done: { label: "Done", hint: "Accepted." },
  dropped: { label: "Dropped", hint: "Given up." },
};

/** As the console's dots and pills have it (components/console.tsx). */
export const STATE_LOOK: Record<WorkState, "desired" | "reconciling" | "settled" | "drift" | "failed"> = {
  proposal: "desired",
  backlog: "desired",
  in_progress: "reconciling",
  parked: "drift",
  review: "drift",
  done: "settled",
  dropped: "desired",
};

/** A package as GET /work lists it. */
export type WorkPackage = {
  id: number;
  /** `WP-<id>`. */
  key: string;
  title: string;
  body: string;
  /** `owner/name` on the forge: where the work is done. */
  repo: string;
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
  created_at: string;
  updated_at: string;
};

export type EventKind = "transition" | "update" | "decision" | "answer" | "summary" | "edit";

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
  at: string;
};

export type LinkKind = "forgejo_issue" | "pr" | "commit" | "session" | "package";

export type WorkLink = { kind: LinkKind; target: string; relation: "blocks" | "relates" | null };

/** GET /work/{key}: the package with its log, links and who each person in it is. */
export type WorkDetail = WorkPackage & {
  events: WorkEvent[];
  links: WorkLink[];
  /** A name for each id the package names. */
  people: Record<string, string>;
};

/** Where the work is: the forge the links point into. */
export const FORGE = "https://git.clusterlean.com";

/** The board's page, and one package's. */
export const workHref = (key?: string) => (key ? `/work?wp=${encodeURIComponent(key)}` : "/work");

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
  };
}

/** The last event of `kind`: a parked package's question, a review's summary. */
export function lastOf(events: WorkEvent[], kind: EventKind): WorkEvent | null {
  for (let i = events.length - 1; i >= 0; i--) if (events[i]!.kind === kind) return events[i]!;
  return null;
}

/** Where a link goes on the forge or here; null for a session, which lives on the machine it ran on. */
export function linkHref(link: WorkLink): string | null {
  const t = link.target;
  switch (link.kind) {
    case "forgejo_issue":
    case "pr": {
      const [repo, n] = t.split("#", 2);
      return repo && n ? `${FORGE}/${repo}/${link.kind === "pr" ? "pulls" : "issues"}/${n}` : null;
    }
    case "commit": {
      const [repo, sha] = t.split("@", 2);
      return repo && sha ? `${FORGE}/${repo}/commit/${sha}` : null;
    }
    case "package":
      return workHref(t);
    default:
      return null;
  }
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

/** What a line of the log says happened, before its body. */
export function eventText(e: WorkEvent): string {
  const moved = e.to_state ? STATE_TEXT[e.to_state].label.toLowerCase() : "";
  switch (e.kind) {
    case "transition":
      if (!e.from_state) return "proposed it";
      if (e.to_state === "backlog" && e.from_state === "proposal") return "approved it";
      if (e.to_state === "in_progress" && e.from_state === "backlog") return "started it";
      if (e.to_state === "done") return "accepted it";
      if (e.to_state === "dropped") return "dropped it";
      return `moved it to ${moved}`;
    case "decision":
      return "parked it, asking";
    case "answer":
      return e.from_state === "review" ? "reopened it" : "answered";
    case "summary":
      return "handed it in for review";
    case "update":
      return "said";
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
