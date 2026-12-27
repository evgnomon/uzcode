// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Workspaces (`uz ws`), as GET /workspaces sends them, and the shell into
// one. No React here, so the tests can read it too.

export type WorkspaceState = "running" | "starting" | "stopped" | "unknown";

export type Workspace = {
  name: string;
  state: WorkspaceState;
  /** Who you are in there. */
  user: string;
  image: string;
  /** The controller that reports it and carries its shells. */
  host_id: string;
  host_name: string;
  cluster_id: string;
  /** The host is heard from. */
  online: boolean;
  /** The host's relay is open: a shell can be had. */
  connected: boolean;
  /** Seconds since the epoch. */
  last_seen_at: number;
};

/** One of your clusters, with the controller a new workspace is made on. */
export type WorkspaceCluster = {
  cluster_id: string;
  host_id: string;
  host_name: string;
  online: boolean;
  /** Its relay is open: a workspace can be made. */
  connected: boolean;
  last_seen_at: number;
};

/** One of your bastions, which takes admin shells. */
export type Bastion = {
  host_id: string;
  host_name: string;
  online: boolean;
  /** Its relay is open: a shell can be had. */
  connected: boolean;
  last_seen_at: number;
};

export type WorkspaceList = { workspaces: Workspace[]; clusters?: WorkspaceCluster[]; bastions?: Bastion[] };

/**
 * What a shell names in place of a workspace when it's an admin shell on
 * its host, a bastion: no workspace name has an @.
 */
export const ADMIN = "@admin";

/** Whether `s` is an admin shell on its host rather than a shell in a workspace. */
export function isAdmin(s: Pick<ShellRef, "ws">): boolean {
  return s.ws === ADMIN;
}

/** The console's page with an admin shell on bastion `host`. */
export function adminShellHref(host: string): string {
  return `/workspaces?${new URLSearchParams({ host, ws: ADMIN })}`;
}

/** Why there's no admin shell on `b` just now; null when there is. */
export function noAdminShell(b: Bastion): string | null {
  if (!b.online) return `${b.host_name} has gone quiet.`;
  if (!b.connected) return `${b.host_name} isn't connected just now; it connects again by itself within a minute.`;
  return null;
}

/** The API path that makes `name` on `host`'s cluster, as `uz ws up` does. */
export function makePath(host: string, name: string): string {
  return `/workspaces/${encodeURIComponent(host)}/${encodeURIComponent(name)}`;
}

/** The API path that stops or starts `name` on `host`; its home stays. */
export function powerPath(host: string, name: string, act: "stop" | "start"): string {
  return `/workspaces/${encodeURIComponent(host)}/${encodeURIComponent(name)}/${act}`;
}

/** A workspace name: up to 50 lowercase letters, digits and dashes, no dash at either end. */
export function validName(name: string): boolean {
  return /^[a-z0-9]([a-z0-9-]{0,48}[a-z0-9])?$/.test(name);
}

/** A login name for the user in a workspace: up to 32, starting with a letter or _, and not root. */
export function validUser(user: string): boolean {
  return /^[a-z_][a-z0-9_-]{0,31}$/.test(user) && user !== "root";
}

/**
 * Who you'd be in a new workspace: your username, else your email's name,
 * made a login name (lowercase, letters, digits, _ and -); "dev" when
 * nothing of it is left, as the image does without one.
 */
export function defaultUser(me: { username?: string | null; email?: string | null } | null | undefined): string {
  for (const from of [me?.username, me?.email?.split("@")[0]]) {
    const user = (from ?? "")
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "")
      .replace(/^[^a-z_]+/, "")
      .slice(0, 32);
    if (validUser(user)) return user;
  }
  return "dev";
}

/** A name for a new workspace on `cluster` that none there has: dev, dev-2, dev-3... */
export function freeName(list: Pick<Workspace, "name" | "cluster_id">[], cluster: string): string {
  const taken = new Set(list.filter((w) => w.cluster_id === cluster).map((w) => w.name));
  for (let n = 1; ; n++) {
    const name = n === 1 ? "dev" : `dev-${n}`;
    if (!taken.has(name)) return name;
  }
}

/** Why a workspace can't be made on `c` just now; null when it can. */
export function noMake(c: WorkspaceCluster): string | null {
  if (!c.online) return `${c.host_name} has gone quiet.`;
  if (!c.connected) return `${c.host_name} isn't connected just now.`;
  return null;
}

/** The console's page with a shell in `w`. */
export function shellHref(w: Pick<Workspace, "host_id" | "name">): string {
  return `/workspaces?${new URLSearchParams({ host: w.host_id, ws: w.name })}`;
}

/**
 * A shell the shells page has open: which workspace, on which host, and the
 * name you gave it, if you did.
 */
export type ShellRef = { host: string; ws: string; name?: string };

/** The longest name a shell takes. */
export const SHELL_NAME_MAX = 64;

/** A name as typed, made one to keep: trimmed and cut short; none when blank. */
export function shellName(typed: string | null | undefined): string | undefined {
  const name = (typed ?? "").trim().slice(0, SHELL_NAME_MAX);
  return name || undefined;
}

/**
 * The shells a /workspaces address names, in order, and which one is in front:
 * `host` and `ws` pairs, as many as there are, a `name` for each when any
 * has one (blank for those without), and `at`, the index of the one in
 * front (the first when there's no `at`).
 */
export function shellsIn(query: URLSearchParams): { shells: ShellRef[]; at: number } {
  const hosts = query.getAll("host");
  const wss = query.getAll("ws");
  const names = query.getAll("name");
  const shells: ShellRef[] = [];
  for (let i = 0; i < Math.min(hosts.length, wss.length); i++) {
    if (!hosts[i] || !wss[i]) continue;
    const name = shellName(names[i]);
    shells.push(name ? { host: hosts[i]!, ws: wss[i]!, name } : { host: hosts[i]!, ws: wss[i]! });
  }
  const at = Number.parseInt(query.get("at") ?? "0", 10);
  return { shells, at: Number.isInteger(at) && at >= 0 && at < shells.length ? at : 0 };
}

/** The /workspaces address with `shells` open and the one at `at` in front. */
export function shellsHref(shells: ShellRef[], at: number): string {
  const q = new URLSearchParams();
  const named = shells.some((s) => s.name);
  for (const s of shells) {
    q.append("host", s.host);
    q.append("ws", s.ws);
    if (named) q.append("name", s.name ?? "");
  }
  if (at > 0 && at < shells.length) q.set("at", String(at));
  const s = q.toString();
  return s ? `/workspaces?${s}` : "/workspaces";
}

/** The API path that hands out a ticket for a shell in `name` on `host`, or an admin shell on it. */
export function ticketPath(host: string, name: string): string {
  if (name === ADMIN) return `/hosts/${encodeURIComponent(host)}/shell`;
  return `/workspaces/${encodeURIComponent(host)}/${encodeURIComponent(name)}/shell`;
}

/**
 * The API path that closes `name` on `host`, as `uz ws down` does: its
 * home stays for the next workspace of that name, unless `purge`.
 */
export function closePath(host: string, name: string, purge = false): string {
  const path = `/workspaces/${encodeURIComponent(host)}/${encodeURIComponent(name)}`;
  return purge ? `${path}?purge=true` : path;
}

/** Why `w` can't be closed, stopped or started just now; null when it can. */
export function noClose(w: Workspace): string | null {
  if (!w.online) return `${w.host_name} has gone quiet.`;
  if (!w.connected) return `${w.host_name} isn't connected just now.`;
  return null;
}

/**
 * The shell's WebSocket on the API at `api`, paid for with `ticket`; an
 * admin shell's with its passkey's `assertion` too (lib/passkeys.ts).
 */
export function shellSocketUrl(api: string, ticket: string, assertion?: string): string {
  const url = new URL("/workspaces/shell", api);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  url.searchParams.set("ticket", ticket);
  if (assertion) url.searchParams.set("assertion", assertion);
  return url.toString();
}

/** Why there's no shell to be had in `w` just now; null when there is. */
export function noShell(w: Workspace): string | null {
  if (w.state === "stopped") return "Stopped. Start it for a shell.";
  if (!w.online) return `${w.host_name} has gone quiet.`;
  if (w.state === "starting") return `Starting on ${w.host_name}…`;
  if (!w.connected)
    return `${w.host_name} isn't connected for shells yet; if it stays so, its daemon is too old: the command on Hosts, pasted on it, brings it up to date.`;
  return null;
}

/** What the page says once a shell ended. */
export function endedWith(code: number): string {
  return code === 0 ? "The shell exited." : `The shell exited with status ${code}.`;
}

/** Where a shell is: opening, open, or over (and why; clean when it exited 0). */
export type ShellLife = { phase: "opening" } | { phase: "open" } | { phase: "over"; why: string; clean: boolean };

/**
 * A tab's life, from the shells in its panes: open while any is, opening
 * while any is on its way, else over, clean only when they all exited 0.
 * Null before it has a pane.
 */
export function tabLife(panes: ShellLife[]): ShellLife | null {
  if (panes.length === 0) return null;
  if (panes.some((l) => l.phase === "open")) return { phase: "open" };
  if (panes.some((l) => l.phase === "opening")) return { phase: "opening" };
  const over = panes as Extract<ShellLife, { phase: "over" }>[];
  return { phase: "over", why: over[0]!.why, clean: over.every((l) => l.clean) };
}

/** What a key does to a shell's panes. */
export type PaneAction = "split-right" | "split-down" | "next" | "previous";

type PaneKeys = Pick<KeyboardEvent, "code" | "ctrlKey" | "shiftKey" | "altKey" | "metaKey">;

/**
 * The pane key `e` is, on a Mac or elsewhere; null when the key is the
 * shell's. Ghostty's keys: on a Mac Cmd+D splits right, Cmd+Shift+D down,
 * Cmd+] and Cmd+[ go to the next and previous pane. Elsewhere Ctrl+D is the
 * shell's (end of input), so it's Ctrl+Shift+O right, Ctrl+Shift+E down,
 * Ctrl+Shift+] and Ctrl+Shift+[ to go.
 */
export function paneKey(e: PaneKeys, mac: boolean): PaneAction | null {
  if (e.altKey) return null;
  if (mac) {
    if (!e.metaKey || e.ctrlKey) return null;
    if (e.code === "KeyD") return e.shiftKey ? "split-down" : "split-right";
    if (e.shiftKey) return null;
    return e.code === "BracketRight" ? "next" : e.code === "BracketLeft" ? "previous" : null;
  }
  if (!e.ctrlKey || !e.shiftKey || e.metaKey) return null;
  const keys: Record<string, PaneAction> = {
    KeyO: "split-right",
    KeyE: "split-down",
    BracketRight: "next",
    BracketLeft: "previous",
  };
  return keys[e.code] ?? null;
}

/** The key for `action`, as a menu shows it. */
export function paneKeyLabel(action: PaneAction, mac: boolean): string {
  const labels: Record<PaneAction, [string, string]> = {
    "split-right": ["Cmd+D", "Ctrl+Shift+O"],
    "split-down": ["Cmd+Shift+D", "Ctrl+Shift+E"],
    next: ["Cmd+]", "Ctrl+Shift+]"],
    previous: ["Cmd+[", "Ctrl+Shift+["],
  };
  return labels[action][mac ? 0 : 1];
}

/** The pane after (or before, `step` -1) `at` among `ids`, round the end. */
export function paneAfter(ids: number[], at: number | null, step: 1 | -1): number | null {
  if (ids.length === 0) return null;
  const i = at === null ? -1 : ids.indexOf(at);
  if (i < 0) return ids[0]!;
  return ids[(i + step + ids.length) % ids.length]!;
}
