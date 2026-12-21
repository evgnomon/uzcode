// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Your hosts: every machine running the uzcode daemon that calls home.
// One command pasted on a host adds it (GET /hosts/install with a
// one-time token from POST /hosts/enrollments). Made for many: the API pages, filters and
// searches, so a thousand hosts are fifty rows at a time, and the counts
// on top say where to look first.

import { useCallback, useEffect, useRef, useState } from "react";
import { Check, ChevronDown, ChevronRight, Copy, Search, Server, SquareTerminal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Dot, List, Pill, type State } from "@/components/console";
import { KeyLegend } from "@/components/kbd";
import { ErrorNote, Section } from "@/components/layout";
import { apiUrl, del, get, post, useMe } from "@/lib/api";
import { adminShellHref } from "@/lib/workspaces";
import {
  ago,
  duration,
  HOST_FILTERS,
  hostHealth,
  hostsPath,
  installCommand,
  pageRange,
  type Enrollment,
  type Host,
  type HostFilter,
  type HostList,
  type HostSort,
} from "@/lib/hosts";
import { navigate } from "@/lib/router";
import { cn } from "@/lib/utils";

const PAGE = 50;
/** How often the list looks again while the page is in view; hosts call every five minutes. */
const REFRESH_MS = 30_000;
/** How often while a host you just gave the command may call for the first time. */
const WAITING_MS = 5_000;

const HEALTH: Record<ReturnType<typeof hostHealth>, { state: State; label: string }> = {
  online: { state: "settled", label: "Online" },
  failing: { state: "failed", label: "Failing" },
  offline: { state: "drift", label: "Offline" },
};

export function Hosts() {
  const { me } = useMe();
  useEffect(() => {
    if (me && !me.user) navigate("/login?next=/hosts", { replace: true });
  }, [me]);

  const [typed, setTyped] = useState("");
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<HostFilter>("all");
  const [sort, setSort] = useState<HostSort>("name");
  const [offset, setOffset] = useState(0);
  const [tick, setTick] = useState(0);
  const [list, setList] = useState<HostList | null>(null);
  const [error, setError] = useState("");
  const [waiting, setWaiting] = useState(false);
  const [adding, setAdding] = useState(false);
  const onWaiting = useCallback((on: boolean) => setWaiting(on), []);
  const searchBox = useRef<HTMLInputElement>(null);

  // Search once typing pauses, from the first page.
  useEffect(() => {
    const t = setTimeout(() => {
      setSearch(typed);
      setOffset(0);
    }, 250);
    return () => clearTimeout(t);
  }, [typed]);

  useEffect(() => {
    if (!me?.user) return;
    const ctl = new AbortController();
    get<HostList>(hostsPath({ search, filter, sort, offset, limit: PAGE }), ctl.signal)
      .then((l) => {
        setList(l);
        setError("");
      })
      .catch((err: Error) => {
        if (!ctl.signal.aborted) setError(err.message);
      });
    return () => ctl.abort();
  }, [me, search, filter, sort, offset, tick]);

  // Look again now and then, and when the tab comes back into view.
  useEffect(() => {
    const again = () => document.visibilityState === "visible" && setTick((n) => n + 1);
    const t = setInterval(again, waiting ? WAITING_MS : REFRESH_MS);
    document.addEventListener("visibilitychange", again);
    return () => {
      clearInterval(t);
      document.removeEventListener("visibilitychange", again);
    };
  }, [waiting]);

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

  if (!me?.user) return null;
  const counts = list?.counts;
  const none = list !== null && list.counts.all === 0 && !search;

  const pick = (f: HostFilter) => {
    setFilter(f);
    setOffset(0);
  };

  return (
    <Section>
      <div className="wrap max-w-[960px]">
        <div className="mb-6 flex flex-wrap items-baseline justify-between gap-3">
          <h1 className="text-xl">Your hosts</h1>
          {counts && counts.all > 0 ? (
            <p className="text-xs text-muted-foreground">
              Each host checks in every five minutes; this page looks again every 30 seconds.
            </p>
          ) : null}
        </div>
        {error ? <ErrorNote>{error}</ErrorNote> : null}
        {list === null && !error ? <p className="text-muted-foreground">Loading your hosts…</p> : null}
        {none ? <Connect first hosts={0} onWaiting={onWaiting} /> : null}
        {list !== null && !none ? (
          <>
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

            {list.hosts.length === 0 ? (
              <p className="rounded-lg border border-dashed px-4 py-6 text-center text-muted-foreground">
                {search ? `No host matches “${search}”.` : "None here, which is good news."}
              </p>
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
              <summary className="cursor-pointer">Add a host</summary>
              {adding ? (
                <div className="pt-3">
                  <Connect hosts={counts?.all ?? 0} onWaiting={onWaiting} />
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
  const [error, setError] = useState("");
  const health = HEALTH[hostHealth(h)];
  // A module that's off on this host isn't broken.
  const broken = h.modules.filter((m) => m.status === "error");
  const Chevron = open ? ChevronDown : ChevronRight;

  const remove = async () => {
    if (!sure) return setSure(true);
    try {
      await del(`/hosts/${h.id}`);
      onRemoved();
    } catch (err) {
      setError((err as Error).message);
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
          <Pill state={health.state}>{health.label}</Pill>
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
            {h.shell ? (
              <Button asChild size="sm" variant="secondary" className="gap-2">
                <a href={adminShellHref(h.id)} title={`A shell on ${h.name} for cluster admin work, recorded in its session logs`}>
                  <SquareTerminal />
                  Admin shell
                </a>
              </Button>
            ) : null}
            <Button variant={sure ? "destructive" : "outline"} size="sm" onClick={remove} onBlur={() => setSure(false)}>
              {sure ? "Remove it for good" : "Remove"}
            </Button>
            {sure ? <span className="max-w-[28ch] text-muted-foreground sm:text-right">It stops calling home until you register it again.</span> : null}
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
 * calls home, the token is spent and the next host gets a new one.
 */
function Connect({ first = false, hosts, onWaiting }: { first?: boolean; hosts: number; onWaiting: (on: boolean) => void }) {
  const [enrollment, setEnrollment] = useState<(Enrollment & { hosts: number }) | null>(null);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const arrived = enrollment !== null && hosts > enrollment.hosts;
  const command = enrollment ? installCommand(apiUrl(), enrollment.token) : "";

  const make = async () => {
    try {
      const made = await post<Enrollment>("/hosts/enrollments");
      setEnrollment({ ...made, hosts });
      setError("");
    } catch (err) {
      setError((err as Error).message);
    }
  };
  // The first command comes with the page; the next one on a click.
  useEffect(() => void make(), []);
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
    <div className={cn(first && "rounded-lg border border-dashed border-border-strong bg-card px-6 py-8")}>
      {first ? (
        <>
          <Server className="mb-3 size-6 text-muted-foreground" strokeWidth={1.5} />
          <h2 className="mb-2 text-base">See all your hosts in one place</h2>
          <p className="mb-4 max-w-[60ch] text-muted-foreground">
            Every box running the uzcode daemon can check in here: whether it's up, which version it runs, and how its mesh,
            firewall and Kubernetes are doing. A thousand of them is fine.
          </p>
        </>
      ) : null}
      <p className="mb-3 max-w-[70ch] text-muted-foreground">
        Paste this on the host, as root or a user with sudo. It installs the uzcode daemon (Linux with systemd, x86_64) and
        registers the host, which shows up here within a minute. Nothing to install on your own machine.
      </p>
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
          <Button variant={arrived ? "default" : "outline"} size="sm" onClick={make}>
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
