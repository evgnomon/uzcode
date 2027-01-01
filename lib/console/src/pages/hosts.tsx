// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Your hosts: every machine running the uzcode daemon that calls home.
// One command pasted on a host adds it (GET /hosts/install with a
// one-time token from POST /hosts/enrollments); "New host" makes one at
// your cloud provider with your own token (POST /servers with `host`),
// whose first boot runs the same script. Either can run workspaces: the
// token then asks for a cluster of its own (`cluster: "single"`), which
// the host's kube module sets up by itself, and its row says how that
// goes. It's on by default until you have a cluster. Made for many: the API pages, filters and
// searches, so a thousand hosts are fifty rows at a time, and the counts
// on top say where to look first.

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Boxes, Check, ChevronDown, ChevronRight, Cloud, Copy, Plus, Search, Server, SquareTerminal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Dot, List, Pill, type State } from "@/components/console";
import { KeyLegend } from "@/components/kbd";
import { ErrorNote, problem, Section } from "@/components/layout";
import { ApiError, apiUrl, del, get, isMember, post, put, staffPost, useMe } from "@/lib/api";
import { links } from "@/lib/links";
import { UPGRADE } from "@/lib/membership";
import { adminShellHref } from "@/lib/workspaces";
import {
  ago,
  cityLabel,
  clusterAsked,
  duration,
  freeHostName,
  HOST_FILTERS,
  hostHealth,
  hostSizes,
  hostsPath,
  installCommand,
  isHostName,
  kubeState,
  pageRange,
  PROVIDERS,
  providerLabel,
  sizeLabel,
  type Enrollment,
  type Host,
  type HostFilter,
  type HostList,
  type HostSort,
  type Server as CloudServer,
  type ServerType,
  type Task,
} from "@/lib/hosts";
import { navigate } from "@/lib/router";
import { cn } from "@/lib/utils";

const PAGE = 50;
/** How often the list looks again while the page is in view; hosts call every five minutes. */
const REFRESH_MS = 30_000;
/** How often while a host you just gave the command may call for the first time. */
const WAITING_MS = 5_000;
/** How often a server being made is asked after. */
const MAKING_MS = 3_000;

/** A server being made to be a host: its create_server task, until it's done. */
type Making = { task: string; name: string; provider: string; error: string | null };

const HEALTH: Record<ReturnType<typeof hostHealth>, { state: State; label: string }> = {
  online: { state: "settled", label: "Online" },
  failing: { state: "failed", label: "Failing" },
  offline: { state: "drift", label: "Offline" },
};

export function Hosts() {
  const { me } = useMe();
  // Without a membership the page is locked: to the account, to upgrade.
  const member = isMember(me);
  useEffect(() => {
    if (me && !me.user) navigate("/login?next=/hosts", { replace: true });
    else if (me && !member) navigate(UPGRADE, { replace: true });
  }, [me, member]);

  const [typed, setTyped] = useState("");
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<HostFilter>("all");
  const [sort, setSort] = useState<HostSort>("name");
  const [offset, setOffset] = useState(0);
  const [tick, setTick] = useState(0);
  const [list, setList] = useState<HostList | null>(null);
  const [error, setError] = useState<ReactNode>("");
  const [waiting, setWaiting] = useState(false);
  const [adding, setAdding] = useState(false);
  const [making, setMaking] = useState<Making[]>([]);
  const [newHost, setNewHost] = useState(false);
  const onWaiting = useCallback((on: boolean) => setWaiting(on), []);
  const coming = list?.coming ?? [];
  const settling =
    waiting ||
    making.length > 0 ||
    coming.length > 0 ||
    Boolean(list?.hosts.some((h) => h.server?.closing || (h.online && kubeState(h)?.state === "coming")));
  const searchBox = useRef<HTMLInputElement>(null);
  // Whether you have a cluster to make workspaces on: a new host runs one
  // of its own by default until you do.
  const [hasCluster, setHasCluster] = useState<boolean | null>(null);
  useEffect(() => {
    if (!member) return;
    get<{ clusters?: unknown[] }>("/workspaces")
      .then((l) => setHasCluster((l.clusters ?? []).length > 0))
      .catch(() => setHasCluster(false));
  }, [me]);

  // Search once typing pauses, from the first page.
  useEffect(() => {
    const t = setTimeout(() => {
      setSearch(typed);
      setOffset(0);
    }, 250);
    return () => clearTimeout(t);
  }, [typed]);

  useEffect(() => {
    if (!member) return;
    const ctl = new AbortController();
    get<HostList>(hostsPath({ search, filter, sort, offset, limit: PAGE }), ctl.signal)
      .then((l) => {
        setList(l);
        setError("");
      })
      .catch((err: Error) => {
        if (!ctl.signal.aborted) setError(problem(err));
      });
    return () => ctl.abort();
  }, [me, search, filter, sort, offset, tick]);

  // Look again now and then, and when the tab comes back into view.
  useEffect(() => {
    const again = () => document.visibilityState === "visible" && setTick((n) => n + 1);
    const t = setInterval(again, settling ? WAITING_MS : REFRESH_MS);
    document.addEventListener("visibilitychange", again);
    return () => {
      clearInterval(t);
      document.removeEventListener("visibilitychange", again);
    };
  }, [settling]);

  // A server being made: its task says how it goes, and is gone once the
  // server is there, which the list then shows as coming.
  useEffect(() => {
    if (making.length === 0) return;
    const t = setInterval(() => {
      for (const m of making) {
        get<Task>(`/tasks/${m.task}`)
          .then((task) => setMaking((all) => all.map((x) => (x.task === m.task ? { ...x, error: task.error } : x))))
          .catch((err: Error) => {
            if (err instanceof ApiError && err.status === 404) {
              setMaking((all) => all.filter((x) => x.task !== m.task));
              setTick((n) => n + 1);
            }
          });
      }
    }, MAKING_MS);
    return () => clearInterval(t);
  }, [making]);

  // "/" jumps to the search, as on most sites with one.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.target instanceof HTMLElement && (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA")) return;
      e.preventDefault();
      searchBox.current?.focus();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  if (!member || !me?.user) return null;
  const counts = list?.counts;
  const none = list !== null && list.counts.all === 0 && !search && coming.length === 0 && making.length === 0;
  const taken = [...(list?.hosts.map((h) => h.name) ?? []), ...coming.map((c) => c.name), ...making.map((m) => m.name)];
  const made = (m: Making) => {
    setMaking((all) => [...all, m]);
    setNewHost(false);
  };
  const newHostButton = (
    <Button size="sm" variant={newHost ? "secondary" : "default"} className="gap-2" aria-expanded={newHost} onClick={() => setNewHost(!newHost)}>
      <Plus />
      New host
    </Button>
  );

  const pick = (f: HostFilter) => {
    setFilter(f);
    setOffset(0);
  };

  return (
    <Section>
      <div className="wrap max-w-[960px]">
        <div className="mb-6 flex flex-wrap items-baseline justify-between gap-3">
          <h1 className="text-xl">Your hosts</h1>
          <div className="flex flex-wrap items-center gap-3">
            {counts && counts.all > 0 ? (
              <p className="text-xs text-muted-foreground">
                Each host checks in every five minutes; this page looks again every 30 seconds.
              </p>
            ) : null}
            {list !== null && !none ? newHostButton : null}
          </div>
        </div>
        {error ? <ErrorNote>{error}</ErrorNote> : null}
        {list === null && !error ? <p className="text-muted-foreground">Loading your hosts…</p> : null}
        {none ? <FirstHost hosts={0} taken={taken} hasCluster={hasCluster} onMade={made} onWaiting={onWaiting} /> : null}
        {list !== null && !none ? (
          <>
            {newHost ? (
              <div className="mb-6 rounded-lg border bg-card px-4 py-4">
                <NewHost taken={taken} hasCluster={hasCluster} onMade={made} onCancel={() => setNewHost(false)} />
              </div>
            ) : null}
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <div role="group" aria-label="Show" className="flex flex-wrap gap-1">
                {HOST_FILTERS.map((f) => (
                  <Button
                    key={f.key}
                    variant={filter === f.key ? "secondary" : "ghost"}
                    size="sm"
                    aria-pressed={filter === f.key}
                    onClick={() => pick(f.key)}
                    className="gap-2"
                  >
                    {f.key === "all" ? null : <Dot state={HEALTH[f.key].state} className="size-1.5" />}
                    {f.label}
                    <span className="font-mono text-xs text-muted-foreground">{(counts?.[f.key] ?? 0).toLocaleString("en-US")}</span>
                  </Button>
                ))}
              </div>
              <div className="relative ml-auto w-full sm:w-64">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  ref={searchBox}
                  type="search"
                  value={typed}
                  onChange={(e) => setTyped(e.target.value)}
                  placeholder="Name, OS, version or IP"
                  aria-label="Search hosts"
                  aria-keyshortcuts="/"
                  className="h-8 pr-8 pl-8"
                />
                <KeyLegend k="/" className="absolute top-1/2 right-2.5 -translate-y-1/2" />
              </div>
            </div>

            <div className="mb-2 flex items-center justify-between gap-3 text-xs text-muted-foreground">
              <span aria-live="polite">{pageRange(list.offset, list.hosts.length, list.total)}</span>
              <label className="flex items-center gap-2">
                Sort
                <select
                  value={sort}
                  onChange={(e) => {
                    setSort(e.target.value as HostSort);
                    setOffset(0);
                  }}
                  className="h-7 rounded-md border bg-background px-2 text-xs text-foreground"
                >
                  <option value="name">by name</option>
                  <option value="quiet">quiet the longest first</option>
                </select>
              </label>
            </div>

            {making.length > 0 || coming.length > 0 ? (
              <List className="mb-3" aria-label="Hosts on their way">
                {making.map((m) => (
                  <MakingRow key={m.task} making={m} onDropped={() => setMaking((all) => all.filter((x) => x.task !== m.task))} />
                ))}
                {coming.map((c) => (
                  <ComingRow key={c.id} server={c} onClosed={() => setTick((n) => n + 1)} />
                ))}
              </List>
            ) : null}

            {list.hosts.length === 0 ? (
              making.length > 0 || coming.length > 0 ? null : (
                <p className="rounded-lg border border-dashed px-4 py-6 text-center text-muted-foreground">
                  {search ? `No host matches “${search}”.` : "None here, which is good news."}
                </p>
              )
            ) : (
              <List>
                {list.hosts.map((h) => (
                  <HostRow key={h.id} host={h} onRemoved={() => setTick((n) => n + 1)} />
                ))}
              </List>
            )}

            {list.total > PAGE ? (
              <div className="mt-3 flex items-center justify-end gap-2">
                <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
                  Previous
                </Button>
                <Button variant="outline" size="sm" disabled={offset + PAGE >= list.total} onClick={() => setOffset(offset + PAGE)}>
                  Next
                </Button>
              </div>
            ) : null}

            <details className="mt-8 rounded-lg border bg-card px-4 py-3" onToggle={(e) => setAdding(e.currentTarget.open)}>
              <summary className="cursor-pointer">Add a machine of your own</summary>
              {adding ? (
                <div className="pt-3">
                  <Connect hosts={counts?.all ?? 0} hasCluster={hasCluster} onWaiting={onWaiting} />
                </div>
              ) : null}
            </details>
          </>
        ) : null}
      </div>
    </Section>
  );
}

function HostRow({ host: h, onRemoved }: { host: Host; onRemoved: () => void }) {
  const [open, setOpen] = useState(false);
  const [sure, setSure] = useState(false);
  const [error, setError] = useState<ReactNode>("");
  const health = HEALTH[hostHealth(h)];
  // A module that's off on this host isn't broken.
  const broken = h.modules.filter((m) => m.status === "error");
  // A host asked to run workspaces says how its Kubernetes comes up; an
  // error of its kube module is among the broken ones already.
  const kube = kubeState(h);
  const Chevron = open ? ChevronDown : ChevronRight;
  const server = h.server ?? null;
  const closing = Boolean(server?.closing);

  // A host made as a cloud server is closed with it; one of your own is
  // only forgotten here.
  const remove = async () => {
    if (!sure) return setSure(true);
    try {
      await del(server ? `/servers/${server.id}` : `/hosts/${h.id}`);
      setSure(false);
      onRemoved();
    } catch (err) {
      setError(problem(err));
    }
  };

  return (
    <li className={cn(h.failing && "bg-failed-soft", !h.online && "bg-drift-soft")}>
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="grid w-full cursor-pointer grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1 px-4 py-3 text-left sm:grid-cols-[auto_minmax(0,1fr)_8rem_7rem_auto]"
      >
        <Dot state={health.state} />
        <div className="min-w-0">
          <span className="font-mono text-[13px]">{h.name}</span>
          <span className="ml-2 truncate text-xs text-muted-foreground">
            {[h.os, h.arch].filter(Boolean).join(" · ")}
          </span>
          {broken.length > 0 && h.online ? (
            <div className="truncate font-mono text-xs text-failed">
              {broken.map((m) => `${m.name}: ${m.detail ?? m.status}`).join(" · ")}
            </div>
          ) : null}
          {kube && kube.state !== "trouble" && h.online ? (
            <div className="flex items-center gap-1.5 truncate text-xs text-muted-foreground" data-kube={kube.state}>
              <Dot state={kube.state === "up" ? "settled" : "reconciling"} className="size-1.5" />
              {kube.detail}
            </div>
          ) : null}
        </div>
        <span className="hidden font-mono text-xs text-muted-foreground sm:block">{h.version ? `v${h.version}` : ""}</span>
        <time
          dateTime={new Date(h.last_seen_at * 1000).toISOString()}
          title={new Date(h.last_seen_at * 1000).toLocaleString()}
          className="hidden text-xs text-muted-foreground sm:block"
        >
          {ago(h.last_seen_at)}
        </time>
        <span className="flex items-center gap-2">
          {closing ? <Pill state="reconciling">Closing</Pill> : <Pill state={health.state}>{health.label}</Pill>}
          <Chevron className="size-4 text-muted-foreground" />
        </span>
      </button>
      {open ? (
        <div className="grid gap-4 border-t border-dashed px-4 py-3 pl-10 text-xs sm:grid-cols-[minmax(0,1fr)_auto]">
          <div>
            <dl className="mb-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1">
              <dt className="text-muted-foreground">Last heard</dt>
              <dd>{ago(h.last_seen_at)}</dd>
              <dt className="text-muted-foreground">Up for</dt>
              <dd>{h.uptime_seconds === null ? "—" : duration(h.uptime_seconds)}</dd>
              <dt className="text-muted-foreground">Calls from</dt>
              <dd className="font-mono">{h.last_ip ?? "—"}</dd>
              <dt className="text-muted-foreground">Daemon</dt>
              <dd className="font-mono">{h.version ? `uzcoded ${h.version}` : "—"}</dd>
              <dt className="text-muted-foreground">Registered</dt>
              <dd>{new Date(h.created_at * 1000).toLocaleDateString()}</dd>
              {server ? (
                <>
                  <dt className="text-muted-foreground">Server</dt>
                  <dd>
                    <span className="font-mono">{server.type}</span> at {providerLabel(server.provider)}
                    {server.public_ip4 ? <span className="ml-2 font-mono text-muted-foreground">{server.public_ip4}</span> : null}
                  </dd>
                </>
              ) : null}
            </dl>
            {h.modules.length > 0 ? (
              <ul className="space-y-1 font-mono">
                {h.modules.map((m) => (
                  <li key={m.name} className="flex gap-2">
                    <Dot state={m.status === "error" ? "failed" : m.status === "off" ? "desired" : "settled"} className="mt-1.5 size-1.5" />
                    <span>
                      {m.name}: <span className={m.status === "error" ? "text-failed" : "text-muted-foreground"}>{m.detail ?? m.status}</span>
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-muted-foreground">No module has reported yet.</p>
            )}
            {!h.online ? (
              <p className="mt-3 text-muted-foreground">
                Gone quiet? Check the daemon there: <code className="font-mono">journalctl -u uzcode</code>
              </p>
            ) : null}
          </div>
          <div className="flex flex-col items-start gap-2 sm:items-end">
            {error ? <ErrorNote>{error}</ErrorNote> : null}
            {kube?.state === "up" ? (
              <Button asChild size="sm" variant="secondary" className="gap-2">
                <a href="/workspaces" title={`Your workspaces, and a new one on ${h.name}'s cluster`}>
                  <Boxes />
                  Workspaces
                </a>
              </Button>
            ) : null}
            {h.shell ? (
              <Button asChild size="sm" variant="secondary" className="gap-2">
                <a href={adminShellHref(h.id)} title={`A shell on ${h.name} for cluster admin work, recorded in its session logs`}>
                  <SquareTerminal />
                  Admin shell
                </a>
              </Button>
            ) : null}
            {closing ? (
              <span className="text-muted-foreground">Closing: {providerLabel(server!.provider)} is deleting the server.</span>
            ) : server ? (
              <>
                <Button variant={sure ? "destructive" : "outline"} size="sm" onClick={remove} onBlur={() => setSure(false)}>
                  {sure ? `Close ${h.name} for good` : "Close"}
                </Button>
                {sure ? (
                  <span className="max-w-[32ch] text-muted-foreground sm:text-right">
                    The server and its disk are deleted at {providerLabel(server.provider)}, and it stops costing you.
                  </span>
                ) : null}
              </>
            ) : (
              <>
                <Button variant={sure ? "destructive" : "outline"} size="sm" onClick={remove} onBlur={() => setSure(false)}>
                  {sure ? "Remove it for good" : "Remove"}
                </Button>
                {sure ? <span className="max-w-[28ch] text-muted-foreground sm:text-right">It stops calling home until you register it again.</span> : null}
              </>
            )}
          </div>
        </div>
      ) : null}
    </li>
  );
}

/**
 * How to get a host here: one command, pasted on the host itself. It
 * carries a one-time token, made as this shows, so nothing is needed on
 * your own machine. `hosts` is how many there are now: once one more
 * calls home, the token is spent and the next host gets a new one. The
 * token asks for the host to run workspaces when that's ticked: on by
 * default while you have no cluster (`hasCluster`, null while unknown).
 * Ticking it or not makes a new command.
 */
function Connect({ hosts, hasCluster, onWaiting }: { hosts: number; hasCluster: boolean | null; onWaiting: (on: boolean) => void }) {
  const [enrollment, setEnrollment] = useState<(Enrollment & { hosts: number }) | null>(null);
  const [error, setError] = useState<ReactNode>("");
  const [copied, setCopied] = useState(false);
  const [run, setRun] = useState<boolean | null>(null);
  const asked = useRef(0);
  const arrived = enrollment !== null && hosts > enrollment.hosts;
  const command = enrollment ? installCommand(apiUrl(), enrollment.token) : "";

  // Only the last one asked for is shown, should two cross.
  const make = async (on: boolean) => {
    const n = ++asked.current;
    try {
      const made = await post<Enrollment>("/hosts/enrollments", clusterAsked(on));
      if (n !== asked.current) return;
      setEnrollment({ ...made, hosts });
      setError("");
    } catch (err) {
      if (n === asked.current) setError(problem(err));
    }
  };
  // Whether it runs workspaces is settled once, when it's known whether you
  // have a cluster, so the command doesn't change under you after that.
  useEffect(() => {
    if (run === null && hasCluster !== null) setRun(!hasCluster);
  }, [hasCluster, run]);
  // The first command comes with the page, a new one with the choice; the next one on a click.
  useEffect(() => {
    if (run !== null) void make(run);
  }, [run]);
  // Look often while a host may be on its way.
  useEffect(() => {
    onWaiting(enrollment !== null && !arrived);
    return () => onWaiting(false);
  }, [enrollment, arrived, onWaiting]);

  const copy = async () => {
    await navigator.clipboard.writeText(command);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div>
      <p className="mb-3 max-w-[70ch] text-muted-foreground">
        Paste this on the host, as root or a user with sudo. It installs the uzcode daemon (Linux with systemd, x86_64) and
        registers the host, which shows up here within a minute. Nothing to install on your own machine.
      </p>
      {run !== null ? <RunWorkspaces on={run} onChange={setRun} className="mb-3" /> : null}
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {enrollment === null && !error ? <p className="mb-3 text-muted-foreground">Making your command…</p> : null}
      {enrollment !== null ? (
        <div className="relative mb-3 rounded-lg border bg-background px-4 py-3 pr-12 font-mono text-xs break-all whitespace-pre-wrap">
          {command}
          <Button variant="ghost" size="icon-xs" aria-label="Copy the command" onClick={copy} className="absolute top-2 right-2">
            {copied ? <Check /> : <Copy />}
          </Button>
        </div>
      ) : null}
      <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
        {arrived ? (
          <span className="text-foreground" aria-live="polite">
            Your host is here. That command is spent; the next host gets a new one.
          </span>
        ) : enrollment !== null ? (
          <span aria-live="polite">
            Good for one host until{" "}
            {new Date(enrollment.expires_at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}. Waiting
            for it to call…
          </span>
        ) : null}
        {enrollment !== null || error ? (
          <Button variant={arrived ? "default" : "outline"} size="sm" onClick={() => void make(run ?? false)}>
            {arrived ? "Add another host" : "New command"}
          </Button>
        ) : null}
        <a href={`${apiUrl()}/hosts/install`} target="_blank" rel="noreferrer" className="underline underline-offset-2">
          Read the script first
        </a>
      </div>
    </div>
  );
}

/**
 * "Run workspaces on it": the host sets up a single-node Kubernetes by
 * itself (its token asks for `cluster: "single"`), and your workspaces go
 * on it.
 */
function RunWorkspaces({
  on,
  disabled,
  onChange,
  className,
}: {
  on: boolean;
  disabled?: boolean;
  onChange: (on: boolean) => void;
  className?: string;
}) {
  return (
    <label className={cn("flex max-w-[70ch] cursor-pointer items-start gap-2", className)}>
      <input
        type="checkbox"
        name="run-workspaces"
        checked={on}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-1 accent-primary"
      />
      <span>
        Run workspaces on it
        <span className="block text-xs text-muted-foreground">
          It sets up Kubernetes by itself (k3s, on this one machine) a minute or two after it shows up here, and your
          workspaces can go on it. Leave it off for a host that only checks in.
        </span>
      </span>
    </label>
  );
}

/** The page with no host yet: make one at your cloud provider, or add a machine you have. */
function FirstHost({
  hosts,
  taken,
  hasCluster,
  onMade,
  onWaiting,
}: {
  hosts: number;
  taken: string[];
  hasCluster: boolean | null;
  onMade: (m: Making) => void;
  onWaiting: (on: boolean) => void;
}) {
  const [newHost, setNewHost] = useState(false);
  return (
    <div className="rounded-lg border border-dashed border-border-strong bg-card px-6 py-8">
      <Server className="mb-3 size-6 text-muted-foreground" strokeWidth={1.5} />
      <h2 className="mb-2 text-base">See all your hosts in one place</h2>
      <p className="mb-6 max-w-[60ch] text-muted-foreground">
        Every box running the uzcode daemon can check in here: whether it's up, which version it runs, and how its mesh,
        firewall and Kubernetes are doing. A thousand of them is fine.
      </p>
      <h3 className="mb-2 flex items-center gap-2 text-sm">
        <Cloud className="size-4 text-muted-foreground" />
        No machine? Make one at your cloud provider
      </h3>
      <div className="mb-8">
        {newHost ? (
          <NewHost taken={taken} hasCluster={hasCluster} onMade={onMade} onCancel={() => setNewHost(false)} />
        ) : (
          <>
            <p className="mb-3 max-w-[70ch] text-muted-foreground">
              With your own Hetzner or UpCloud token: pick a size, and the server comes up with the uzcode daemon on it.
            </p>
            <Button size="sm" className="gap-2" onClick={() => setNewHost(true)}>
              <Plus />
              New host
            </Button>
          </>
        )}
      </div>
      <h3 className="mb-2 flex items-center gap-2 text-sm">
        <Server className="size-4 text-muted-foreground" />
        Or add a machine you have
      </h3>
      <Connect hosts={hosts} hasCluster={hasCluster} onWaiting={onWaiting} />
    </div>
  );
}

type Step = "loading" | "token" | "checking" | "form";

/**
 * Makes a cloud server to be a host, with the user's own provider token:
 * it asks for one the first time (PUT /providers/{name}/credentials),
 * fills the catalog everyone shares when the account may and the browser is on
 * the mesh (POST /servers/sync on the staff port, `catalog.sync`), checks the token and offers the sizes and cities (GET
 * /servers/types, which asks the provider with it), and makes the server (POST /servers
 * with `host`, and `cluster` when it runs workspaces: on by default while
 * you have no cluster). The provider bills the user's own account for it.
 */
function NewHost({
  taken,
  hasCluster,
  onMade,
  onCancel,
}: {
  taken: string[];
  hasCluster: boolean | null;
  onMade: (m: Making) => void;
  onCancel?: () => void;
}) {
  const [run, setRun] = useState<boolean | null>(null);
  const runs = run ?? hasCluster !== true;
  const [step, setStep] = useState<Step>("loading");
  const [error, setError] = useState<ReactNode>("");
  const [configured, setConfigured] = useState<string[]>([]);
  const [types, setTypes] = useState<ServerType[]>([]);
  const [tokenFor, setTokenFor] = useState("hetzner");
  const [token, setToken] = useState("");
  const [provider, setProvider] = useState("");
  const [size, setSize] = useState("");
  const [city, setCity] = useState("");
  const [name, setName] = useState(() => freeHostName(taken));
  const [busy, setBusy] = useState(false);

  const sizes = hostSizes(types, provider);
  const chosen = sizes.find((t) => t.type === size);
  const pickProvider = (p: string, all = types) => {
    setProvider(p);
    const first = hostSizes(all, p).find((t) => t.architecture !== "arm") ?? hostSizes(all, p)[0];
    setSize(first?.type ?? "");
    setCity(first?.cities[0] ?? "");
  };
  const pickSize = (series: string) => {
    setSize(series);
    const t = sizes.find((x) => x.type === series);
    if (t && !t.cities.includes(city)) setCity(t.cities[0] ?? "");
  };

  // The token works when the provider lists what it has with it.
  const check = async (on: string[]) => {
    setStep("checking");
    setError("");
    try {
      // Only staff write the shared catalog, from the mesh; a member, or
      // staff off the mesh, reads what's there.
      await staffPost("/servers/sync");
      const { types: all } = await get<{ types: ServerType[] }>("/servers/types");
      setTypes(all);
      setConfigured(on);
      const usable = on.filter((p) => hostSizes(all, p).length > 0);
      if (usable.length === 0) {
        setError(`${on.map(providerLabel).join(" and ")} offered no server size to make one in.`);
        setStep("token");
        return;
      }
      pickProvider(usable[0]!, all);
      setStep("form");
    } catch (err) {
      setError(problem(err));
      setStep("token");
    }
  };

  useEffect(() => {
    get<{ providers: { provider: string; configured: boolean }[] }>("/providers/credentials")
      .then(({ providers }) => {
        const on = providers.filter((p) => p.configured).map((p) => p.provider);
        if (on.length > 0) void check(on);
        else setStep("token");
      })
      .catch((err: Error) => {
        setError(problem(err));
        setStep("token");
      });
  }, []);

  const saveToken = async () => {
    setBusy(true);
    setError("");
    try {
      await put(`/providers/${tokenFor}/credentials`, { credentials: { apiKey: token.trim() } });
      setToken("");
      await check([...new Set([...configured, tokenFor])]);
    } catch (err) {
      setError(problem(err));
    } finally {
      setBusy(false);
    }
  };

  const nameTaken = taken.includes(name);
  const why = !isHostName(name)
    ? "A name is lowercase letters, digits and dashes, like box-1."
    : nameTaken
      ? `There's a host called ${name} already.`
      : !chosen || !city
        ? "Pick a size and a city."
        : null;

  const make = async () => {
    if (why || !chosen) return;
    setBusy(true);
    setError("");
    try {
      const task = await post<Task>("/servers", { name, type: `${chosen.type}-${city}`, host: true, ...clusterAsked(runs) });
      onMade({ task: task.id, name, provider, error: task.error });
    } catch (err) {
      setError(problem(err));
      setBusy(false);
    }
  };

  const field = "h-8 w-full min-w-0 rounded-md border bg-background px-2 text-sm text-foreground";
  const info = PROVIDERS.find((p) => p.key === tokenFor) ?? PROVIDERS[0]!;

  if (step === "loading" || step === "checking") {
    return <p className="text-muted-foreground">{step === "loading" ? "Looking for your provider token…" : "Asking your provider what it has…"}</p>;
  }

  if (step === "token") {
    return (
      <form
        aria-label="Your provider token"
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          void saveToken();
        }}
      >
        <p className="max-w-[70ch] text-muted-foreground">
          The server is made in your own cloud account, and your provider bills you for it directly; uzcode bills nothing for
          it. You can take your token back any time.
        </p>
        <p className="max-w-[70ch] text-muted-foreground">
          We keep your token encrypted, but we can decrypt it: that's how we make and close servers for you. Whoever has it can
          do what it can, like making, resetting and deleting servers.{" "}
          <a href={links().privacy} target="_blank" rel="noreferrer" className="underline underline-offset-2">
            What we keep, and why
          </a>
          .
        </p>
        {error ? <ErrorNote>{error}</ErrorNote> : null}
        <div className="grid gap-3 sm:grid-cols-[10rem_minmax(0,1fr)]">
          <label className="block">
            <span className="mb-1 block text-xs text-muted-foreground">Provider</span>
            <select value={tokenFor} disabled={busy} onChange={(e) => setTokenFor(e.target.value)} className={field}>
              {PROVIDERS.map((p) => (
                <option key={p.key} value={p.key}>
                  {p.label}
                </option>
              ))}
            </select>
          </label>
          <label className="block">
            <span className="mb-1 block text-xs text-muted-foreground">API token</span>
            <Input
              type="password"
              autoComplete="off"
              value={token}
              disabled={busy}
              onChange={(e) => setToken(e.target.value)}
              placeholder={`Your ${info.label} API token`}
              className="h-8 font-mono"
            />
          </label>
        </div>
        <p className="text-xs text-muted-foreground">
          {info.label} needs {info.token}:{" "}
          <a href={info.where} target="_blank" rel="noreferrer" className="underline underline-offset-2">
            {new URL(info.where).host}
          </a>
          .
        </p>
        <div className="flex flex-wrap gap-2">
          <Button type="submit" size="sm" disabled={busy || !token.trim()}>
            {busy ? "Checking it…" : "Use this token"}
          </Button>
          {configured.length > 0 ? (
            <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => void check(configured)}>
              Back
            </Button>
          ) : onCancel ? (
            <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={onCancel}>
              Cancel
            </Button>
          ) : null}
        </div>
      </form>
    );
  }

  const usable = configured.filter((p) => hostSizes(types, p).length > 0);
  return (
    <form
      aria-label="New host"
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault();
        void make();
      }}
    >
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="block">
          <span className="mb-1 block text-xs text-muted-foreground">Name</span>
          <Input
            value={name}
            disabled={busy}
            maxLength={63}
            onChange={(e) => setName(e.target.value.trim().toLowerCase())}
            className="h-8 font-mono"
          />
        </label>
        {usable.length > 1 ? (
          <label className="block">
            <span className="mb-1 block text-xs text-muted-foreground">Provider</span>
            <select value={provider} disabled={busy} onChange={(e) => pickProvider(e.target.value)} className={field}>
              {usable.map((p) => (
                <option key={p} value={p}>
                  {providerLabel(p)}
                </option>
              ))}
            </select>
          </label>
        ) : null}
        <label className="block">
          <span className="mb-1 block text-xs text-muted-foreground">Size</span>
          <select value={size} disabled={busy} onChange={(e) => pickSize(e.target.value)} className={field} aria-label="Size">
            {sizes.map((t) => (
              <option key={t.type} value={t.type}>
                {sizeLabel(t)}
              </option>
            ))}
          </select>
        </label>
        <label className="block">
          <span className="mb-1 block text-xs text-muted-foreground">City</span>
          <select value={city} disabled={busy} onChange={(e) => setCity(e.target.value)} className={field} aria-label="City">
            {(chosen?.cities ?? []).map((c) => (
              <option key={c} value={c}>
                {cityLabel(c)}
              </option>
            ))}
          </select>
        </label>
      </div>
      <RunWorkspaces on={runs} disabled={busy} onChange={setRun} />
      <p className="max-w-[70ch] text-xs text-muted-foreground">
        Debian 13, with the uzcode daemon installed on its first boot; it shows up here in a minute or two.{" "}
        {providerLabel(provider)} bills your own account for it by the hour until you close it here.
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" size="sm" disabled={busy || Boolean(why)} title={why ?? undefined}>
          {busy ? `Making ${name}…` : `Make ${name || "it"}`}
        </Button>
        {onCancel ? (
          <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={onCancel}>
            Cancel
          </Button>
        ) : null}
        <Button type="button" size="sm" variant="link" disabled={busy} onClick={() => setStep("token")} className="text-muted-foreground">
          Use another token
        </Button>
      </div>
      {why && name ? <p className="text-xs text-muted-foreground">{why}</p> : null}
    </form>
  );
}

/** A server the provider is making: its task, with what the provider said if it turned it down. */
function MakingRow({ making: m, onDropped }: { making: Making; onDropped: () => void }) {
  const [error, setError] = useState<ReactNode>("");
  const stop = async () => {
    try {
      await del(`/tasks/${m.task}`);
      onDropped();
    } catch (err) {
      setError(problem(err));
    }
  };
  return (
    <li className={cn("grid grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1 px-4 py-3", m.error && "bg-failed-soft")}>
      <Dot state={m.error ? "failed" : "reconciling"} />
      <div className="min-w-0">
        <span className="font-mono text-[13px]">{m.name}</span>
        <span className="ml-2 text-xs text-muted-foreground">
          {m.error ? `${providerLabel(m.provider)} turned it down; trying again` : `${providerLabel(m.provider)} is making the server…`}
        </span>
        {m.error ? <div className="font-mono text-xs break-words text-failed">{m.error}</div> : null}
        {error ? <div className="text-xs text-failed">{error}</div> : null}
      </div>
      {m.error ? (
        <Button variant="outline" size="sm" onClick={stop}>
          Stop trying
        </Button>
      ) : (
        <Pill state="reconciling">Making</Pill>
      )}
    </li>
  );
}

/** A server made to be a host that hasn't called home yet: booting, installing, or stuck. */
function ComingRow({ server: c, onClosed }: { server: CloudServer; onClosed: () => void }) {
  const [sure, setSure] = useState(false);
  const [error, setError] = useState<ReactNode>("");
  const age = (Date.now() - new Date(c.created).getTime()) / 1000;
  const late = age > 15 * 60;
  const close = async () => {
    if (!sure) return setSure(true);
    try {
      await del(`/servers/${c.id}`);
      setSure(false);
      onClosed();
    } catch (err) {
      setError(problem(err));
    }
  };
  return (
    <li className={cn("grid grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1 px-4 py-3", late && "bg-drift-soft")}>
      <Dot state={late ? "drift" : "reconciling"} />
      <div className="min-w-0">
        <span className="font-mono text-[13px]">{c.name}</span>
        <span className="ml-2 text-xs text-muted-foreground">
          <span className="font-mono">{c.type}</span> at {providerLabel(c.provider)}
          {c.public_ip4 ? <span className="ml-2 font-mono">{c.public_ip4}</span> : null}
        </span>
        <div className="text-xs text-muted-foreground">
          {c.closing
            ? `${providerLabel(c.provider)} is deleting the server.`
            : late
              ? "It hasn't called home since it was made. Close it, and make another if you like."
              : "Booting and installing the uzcode daemon; it shows up as a host in a minute or two."}
        </div>
        {sure ? <div className="text-xs text-muted-foreground">The server and its disk are deleted at {providerLabel(c.provider)}.</div> : null}
        {error ? <div className="text-xs text-failed">{error}</div> : null}
      </div>
      {c.closing ? (
        <Pill state="reconciling">Closing</Pill>
      ) : (
        <Button variant={sure ? "destructive" : "outline"} size="sm" onClick={close} onBlur={() => setSure(false)}>
          {sure ? `Close ${c.name} for good` : "Close"}
        </Button>
      )}
    </li>
  );
}
