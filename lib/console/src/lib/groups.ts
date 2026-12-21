// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Your clusters' node groups (ADR-0002), as GET /groups sends them: what
// each cluster's autoscaler says, handed on by one of its controllers
// (lib/autoscaler/src/status.rs has the shape), and the words the Groups
// page says them with. No React here, so the tests can read it too.

/** As the console's dots and pills have it (components/console.tsx). */
type State = "desired" | "reconciling" | "settled" | "drift" | "failed";

export type GroupNode = {
  name: string;
  /** ready, not ready, cordoned, creating, replacing, draining, retiring, removing, dead; a bastion's server says its own. */
  state: string;
  provider: string;
  location: string;
  server_type: string;
  /** Seconds since the epoch. */
  created?: number;
  up_to_date: boolean;
  /** Why it isn't up to date. */
  out_of_date?: string;
  /** Since when it has had nothing to do, in a group that gives idle nodes back. */
  idle_since?: number;
  /** What it costs per hour, when the price is known. */
  hourly?: number;
};

export type Offer = { name: string; server_type: string; locations: string[] };

export type Group = {
  name: string;
  role: string;
  zone?: string;
  size?: number;
  min?: number;
  max?: number;
  providers: Offer[];
  /** What its servers cost per hour now. */
  hourly: number;
  /** What it cost this month so far. */
  month_cost: number;
  /** Servers whose price isn't known, left out of `hourly`. */
  unpriced?: number;
  nodes: GroupNode[];
};

/** One of the autoscaler's decisions. */
export type Decision = {
  at: number;
  /** Normal, or Warning for a failure or a report. */
  type: string;
  reason: string;
  group?: string;
  message: string;
};

export type GroupStatus = {
  /** When the autoscaler said it, seconds since the epoch. */
  at: number;
  currency: string;
  /** The month `month_cost` is for, "2026-12". */
  month: string;
  groups: Group[];
  /** Newest first. */
  events: Decision[];
};

export type GroupCluster = {
  cluster_id: string;
  /** The controller it came from, which rotates nodes. */
  host_id: string;
  host_name: string;
  online: boolean;
  /** A rotation can be asked for. */
  connected: boolean;
  last_seen_at: number;
  status: GroupStatus;
};

export type GroupList = { clusters: GroupCluster[] };

/** "3", or "1–3" for a group that follows the load. */
export function sizeText(g: Pick<Group, "size" | "min" | "max">): string {
  if (g.size !== undefined && g.size !== null) return String(g.size);
  if (g.min !== undefined && g.max !== undefined && g.min !== null && g.max !== null) return `${g.min}–${g.max}`;
  return "—";
}

/** The nodes that count toward its size: not on their way out, nor still being made. */
export function liveNodes(g: Pick<Group, "nodes">): number {
  return g.nodes.filter((n) => !["creating", "removing", "dead", "draining", "retiring"].includes(n.state)).length;
}

const BUSY = new Set(["creating", "replacing", "draining", "retiring", "removing"]);
const BROKEN = new Set(["not ready", "dead", "off", "stopped"]);

/** How a node's state shows: its dot and its words. */
export function nodeLook(n: Pick<GroupNode, "state">): { state: State; label: string } {
  const label = n.state.charAt(0).toUpperCase() + n.state.slice(1);
  if (BUSY.has(n.state)) return { state: "reconciling", label };
  if (BROKEN.has(n.state)) return { state: "failed", label };
  if (n.state === "cordoned") return { state: "drift", label };
  return { state: "settled", label };
}

/** A decision's dot: a failure or report in red, the rest done. */
export function decisionState(d: Pick<Decision, "type">): State {
  return d.type === "Warning" ? "failed" : "settled";
}

/** "€0.12", with cents down to a tenth below a euro, so a cheap hour still shows. */
export function money(amount: number, currency = "EUR"): string {
  const digits = Math.abs(amount) < 1 && amount !== 0 ? 3 : 2;
  try {
    return new Intl.NumberFormat("en-US", { style: "currency", currency, minimumFractionDigits: 2, maximumFractionDigits: digits }).format(amount);
  } catch {
    return `${amount.toFixed(digits)} ${currency}`;
  }
}

/** Hours in an average month, for what an hourly cost comes to. */
export const MONTH_HOURS = 730;

/** What the cluster's groups cost per hour now and this month. */
export function clusterCost(s: Pick<GroupStatus, "groups">): { hourly: number; month: number } {
  return s.groups.reduce((t, g) => ({ hourly: t.hourly + g.hourly, month: t.month + g.month_cost }), { hourly: 0, month: 0 });
}

/** "December 2026" for "2026-12". */
export function monthName(month: string): string {
  const [y, m] = month.split("-").map(Number);
  if (!y || !m) return month;
  return new Date(Date.UTC(y, m - 1, 1)).toLocaleDateString("en-US", { month: "long", year: "numeric", timeZone: "UTC" });
}

/** The decisions about `group`, newest first; those about no group for "". */
export function decisionsOf(s: Pick<GroupStatus, "events">, group: string): Decision[] {
  return s.events.filter((d) => (d.group ?? "") === group);
}

/** Where to ask for `group` (one node of it, when the body names it) to be rotated. */
export function rotatePath(hostId: string, group: string): string {
  return `/groups/${encodeURIComponent(hostId)}/${encodeURIComponent(group)}/rotate`;
}

/** A group whose nodes can be rotated from here: any but the bastion, which is replaced on its own. */
export function rotatable(g: Pick<Group, "role">): boolean {
  return g.role !== "bastion";
}

/** "worker · ci", "controller". */
export function roleText(g: Pick<Group, "role" | "zone">): string {
  return g.zone && g.zone !== g.role ? `${g.role} · ${g.zone}` : g.role;
}

/** "hetzner fsn1, nbg1 · upcloud de-fra1". */
export function placesText(g: Pick<Group, "providers">): string {
  return g.providers.map((o) => `${o.name} ${o.server_type} in ${o.locations.join(", ")}`).join(" · ");
}
