// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Hosts calling home (lib/daemon's callhome module), as GET /hosts sends
// them, and the words the hosts page says them with. No React here, so the
// tests can read it too.

export type HostModule = { name: string; status: string; detail?: string };

export type Host = {
  id: string;
  name: string;
  version: string;
  arch: string;
  os: string;
  modules: HostModule[];
  /** It takes an admin shell from here just now: a bastion, connected. */
  shell?: boolean;
  uptime_seconds: number | null;
  last_ip: string | null;
  online: boolean;
  /** Online, with a module that hit an error. */
  failing: boolean;
  /** Seconds since the epoch. */
  last_seen_at: number;
  created_at: number;
  /** The cloud server it is, when it was made as one here: closing it deletes the server. */
  server?: Server | null;
  /** The cluster it was enrolled to run, "single" for one of its own; set up by its kube module. */
  cluster?: string | null;
};

/**
 * Where a host enrolled to run workspaces is with its Kubernetes, from its
 * kube module's status: `coming` until k3s runs (the module is off until
 * the daemon has the settings, and reports once the install is through),
 * `trouble` while it hits an error and tries again, `up` once it runs.
 * Null for a host not asked to run a cluster.
 */
export function kubeState(h: Pick<Host, "cluster" | "modules">): { state: "coming" | "trouble" | "up"; detail: string } | null {
  if (!h.cluster) return null;
  const kube = h.modules.find((m) => m.name === "kube");
  if (kube?.status === "ok") return { state: "up", detail: "Kubernetes runs; your workspaces can go on it" };
  if (kube?.status === "error") return { state: "trouble", detail: `Kubernetes: ${kube.detail ?? "error"}; trying again` };
  return { state: "coming", detail: "Setting up Kubernetes for your workspaces, a minute or two…" };
}

/** The body of POST /hosts/enrollments, and the `cluster` of POST /servers: a cluster of its own, or none. */
export function clusterAsked(run: boolean): { cluster?: "single" } {
  return run ? { cluster: "single" } : {};
}

/** A cloud server, as GET /servers and GET /hosts send it. */
export type Server = {
  id: string;
  provider: string;
  name: string;
  /** Our own "{series}-{city}", e.g. "x1-fsn". */
  type: string;
  status: string;
  /** DELETE /servers/{id} is under way. */
  closing?: boolean;
  public_ip4: string | null;
  public_ip6: string | null;
  created: string;
};

export type HostFilter = "all" | "online" | "offline" | "failing";
export type HostSort = "name" | "quiet";
export type HostCounts = Record<HostFilter, number>;

export type HostList = {
  hosts: Host[];
  total: number;
  counts: HostCounts;
  limit: number;
  offset: number;
  /** Servers made to be hosts that haven't called home yet. */
  coming?: Server[];
};

export const HOST_FILTERS: { key: HostFilter; label: string }[] = [
  { key: "all", label: "All" },
  { key: "online", label: "Online" },
  { key: "failing", label: "Failing" },
  { key: "offline", label: "Offline" },
];

/** The API path for one page of hosts. */
export function hostsPath(q: { search: string; filter: HostFilter; sort: HostSort; offset: number; limit: number }): string {
  const params = new URLSearchParams();
  if (q.search.trim()) params.set("q", q.search.trim());
  if (q.filter !== "all") params.set("state", q.filter);
  if (q.sort !== "name") params.set("sort", q.sort);
  if (q.offset > 0) params.set("offset", String(q.offset));
  params.set("limit", String(q.limit));
  return `/hosts?${params}`;
}

/** Online and fine, online with a module in trouble, or gone quiet. */
export function hostHealth(h: Host): "online" | "failing" | "offline" {
  return !h.online ? "offline" : h.failing ? "failing" : "online";
}

/** "just now", "4 min ago", "3 h ago", "2 d ago", from seconds since the epoch. */
export function ago(at: number, now = Date.now() / 1000): string {
  const s = Math.max(0, Math.round(now - at));
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

/** "5 min", "3 h 20 min", "12 d 4 h". */
export function duration(seconds: number): string {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return h > 0 ? `${d} d ${h} h` : `${d} d`;
  if (h > 0) return m > 0 ? `${h} h ${m} min` : `${h} h`;
  return `${m} min`;
}

/** "1–50 of 1,000". */
export function pageRange(offset: number, shown: number, total: number): string {
  const n = (v: number) => v.toLocaleString("en-US");
  if (total === 0) return "none";
  return `${n(offset + 1)}–${n(offset + shown)} of ${n(total)}`;
}

/** POST /hosts/enrollments: a token one host registers with, once. */
export type Enrollment = { token: string; expires_at: number };

/** The one command that puts the daemon on a host and registers it with `token`. */
export function installCommand(api: string, token: string): string {
  return `curl -fsSL ${api.replace(/\/+$/, "")}/hosts/install | sh -s ${token}`;
}

/** GET /servers/types: one size a provider makes servers in, and where. */
export type ServerType = {
  /** Our own series, e.g. "x1"; with a city it's what POST /servers takes. */
  type: string;
  provider: string;
  architecture: string | null;
  cpu: number;
  memory_gb: number;
  disk_gb: number;
  cities: string[];
};

/** GET /tasks/{id}: a server being made or deleted; it 404s once done. */
export type Task = { id: string; kind: string; state: string; error: string | null };

/** The providers a host can be made at, with where to get a token for it. */
export const PROVIDERS: { key: string; label: string; token: string; where: string }[] = [
  {
    key: "hetzner",
    label: "Hetzner",
    token: "an API token with Read & Write, from your project's Security page",
    where: "https://console.hetzner.cloud/projects",
  },
  {
    key: "upcloud",
    label: "UpCloud",
    token: "an API token, from the Hub's account page",
    where: "https://hub.upcloud.com/account/overview",
  },
];

export function providerLabel(key: string): string {
  return PROVIDERS.find((p) => p.key === key)?.label ?? key;
}

const CITIES: Record<string, string> = {
  ams: "Amsterdam",
  ash: "Ashburn",
  chi: "Chicago",
  cop: "Copenhagen",
  fra: "Frankfurt",
  fsn: "Falkenstein",
  hel: "Helsinki",
  hil: "Hillsboro",
  lon: "London",
  mad: "Madrid",
  nbg: "Nuremberg",
  nyc: "New York",
  sin: "Singapore",
  sjo: "San Jose",
  sto: "Stockholm",
  syd: "Sydney",
  war: "Warsaw",
};

/** "Falkenstein", or the code itself for a city this doesn't know. */
export function cityLabel(code: string): string {
  return CITIES[code] ?? code.toUpperCase();
}

/** "2 vCPU · 4 GB · 40 GB disk", and "Arm" when it is one. */
export function sizeLabel(t: ServerType): string {
  const arm = t.architecture === "arm" ? " · Arm" : "";
  return `${t.cpu} vCPU · ${t.memory_gb} GB · ${t.disk_gb} GB disk${arm}`;
}

/** `provider`'s sizes that can be had somewhere, smallest first, x86 before Arm at the same size. */
export function hostSizes(types: ServerType[], provider: string): ServerType[] {
  return types
    .filter((t) => t.provider === provider && t.cities.length > 0)
    .sort(
      (a, b) =>
        a.memory_gb - b.memory_gb ||
        a.cpu - b.cpu ||
        Number(a.architecture === "arm") - Number(b.architecture === "arm") ||
        a.disk_gb - b.disk_gb ||
        a.type.localeCompare(b.type),
    );
}

/** Whether `name` does for a server and its hostname, as the API checks: a lowercase DNS label. */
export function isHostName(name: string): boolean {
  return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(name);
}

/** "host-1", else the first "host-N" none of `taken` is called. */
export function freeHostName(taken: string[]): string {
  const names = new Set(taken);
  let n = 1;
  while (names.has(`host-${n}`)) n++;
  return `host-${n}`;
}
