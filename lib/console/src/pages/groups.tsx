// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Your clusters' node groups (ADR-0002), as their autoscaler keeps them:
// each group's size (or min and max), its nodes with their state, where
// they run, how old they are and whether they're up to date, what it costs
// now and this month, and what the autoscaler decided lately: nodes added
// for load, given back when idle, replaced when dead, rotated when out of
// date, and what failed. A button rotates a group, or one node of it; the
// autoscaler does it new before old. The page looks again every few
// seconds, so a burst, its scale-down or a rotation shows as it happens.

import { useEffect, useState, type ReactNode } from "react";
import { RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dot, Pill } from "@/components/console";
import { ErrorNote, problem, Section } from "@/components/layout";
import { get, isMember, post, useMe } from "@/lib/api";
import { UPGRADE } from "@/lib/membership";
import {
  clusterCost,
  decisionsOf,
  decisionState,
  liveNodes,
  money,
  MONTH_HOURS,
  monthName,
  nodeLook,
  placesText,
  roleText,
  rotatable,
  rotatePath,
  sizeText,
  type Decision,
  type Group,
  type GroupCluster,
  type GroupList,
  type GroupNode,
} from "@/lib/groups";
import { ago, duration, providerLabel } from "@/lib/hosts";
import { navigate } from "@/lib/router";
import { cn } from "@/lib/utils";

/** How often the page looks again: the autoscaler acts every ten seconds. */
const REFRESH_MS = 5_000;
/** The decisions shown for a group before "all of them". */
const SHOWN = 8;

export function Groups() {
  const { me } = useMe();
  // Without a membership the page is locked: to the account, to upgrade.
  const member = isMember(me);
  useEffect(() => {
    if (me && !me.user) navigate("/login?next=/groups", { replace: true });
    else if (me && !member) navigate(UPGRADE, { replace: true });
  }, [me, member]);

  const [list, setList] = useState<GroupList | null>(null);
  const [error, setError] = useState<ReactNode>("");
  const [tick, setTick] = useState(0);
  const again = () => setTick((n) => n + 1);

  useEffect(() => {
    if (!member) return;
    const ctl = new AbortController();
    get<GroupList>("/groups", ctl.signal)
      .then((l) => {
        setList(l);
        setError("");
      })
      .catch((err: Error) => {
        if (!ctl.signal.aborted) setError(problem(err));
      });
    return () => ctl.abort();
  }, [me, tick]);

  useEffect(() => {
    const look = () => document.visibilityState === "visible" && again();
    const t = setInterval(look, REFRESH_MS);
    document.addEventListener("visibilitychange", look);
    return () => {
      clearInterval(t);
      document.removeEventListener("visibilitychange", look);
    };
  }, []);

  if (!member || !me?.user) return null;
  return (
    <Section>
      <div className="wrap max-w-[1080px]">
        <div className="mb-6 flex flex-wrap items-baseline justify-between gap-3">
          <h1 className="text-xl">Your node groups</h1>
          <p className="text-xs text-muted-foreground">
            Your clusters' autoscaler keeps each group at its size, replaces dead nodes and rotates old ones. This page looks again every
            five seconds.
          </p>
        </div>
        {error ? <ErrorNote>{error}</ErrorNote> : null}
        {list === null && !error ? <p className="text-muted-foreground">Loading your groups…</p> : null}
        {list !== null && list.clusters.length === 0 ? (
          <p className="rounded-lg border border-dashed px-4 py-6 text-center text-muted-foreground">
            None of your clusters has node groups yet. Once a cluster's controllers call home and its autoscaler runs, its groups show here:
            each node, what it costs, and what the autoscaler does about them.
          </p>
        ) : null}
        {list?.clusters.map((c) => <Cluster key={c.cluster_id} cluster={c} onChanged={again} />)}
      </div>
    </Section>
  );
}

function Cluster({ cluster: c, onChanged }: { cluster: GroupCluster; onChanged: () => void }) {
  const s = c.status;
  const cost = clusterCost(s);
  const general = decisionsOf(s, "");
  return (
    <section aria-label={`The cluster on ${c.host_name}`} className="mb-10">
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <h2 className="text-base">
          Cluster of <span className="font-mono">{c.host_name}</span>
          <span className="ml-3 text-xs text-muted-foreground">
            {c.connected ? "connected" : c.online ? "online, not connected" : "offline"} · the autoscaler said this {ago(s.at)}
          </span>
        </h2>
        <p className="text-sm" data-cost="cluster">
          {money(cost.hourly, s.currency)}/h now <span className="text-muted-foreground">(about {money(cost.hourly * MONTH_HOURS, s.currency)} a month)</span>{" "}
          · {money(cost.month, s.currency)} in {monthName(s.month)}
        </p>
      </div>
      <div className="space-y-4">
        {s.groups.map((g) => (
          <GroupCard key={g.name} cluster={c} group={g} decisions={decisionsOf(s, g.name)} onChanged={onChanged} />
        ))}
      </div>
      {general.length > 0 ? (
        <div className="mt-4 rounded-lg border bg-card px-4 py-3">
          <h3 className="mb-2 text-sm">About the whole cluster</h3>
          <Decisions decisions={general} />
        </div>
      ) : null}
    </section>
  );
}

function GroupCard({ cluster: c, group: g, decisions, onChanged }: { cluster: GroupCluster; group: Group; decisions: Decision[]; onChanged: () => void }) {
  const currency = c.status.currency;
  const live = liveNodes(g);
  const stale = g.nodes.filter((n) => !n.up_to_date).length;
  const [sure, setSure] = useState(false);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [error, setError] = useState<ReactNode>("");

  const rotate = async (node?: string) => {
    setBusy(true);
    setError("");
    try {
      await post(rotatePath(c.host_id, g.name), node ? { node } : {});
      setNote(
        node
          ? `${node} is marked out of date: a new node comes up first, then it's drained and goes.`
          : `Every node of ${g.name} is marked out of date: they're replaced one at a time, each new one first.`,
      );
      onChanged();
    } catch (err) {
      setError(problem(err));
    } finally {
      setBusy(false);
      setSure(false);
    }
  };

  return (
    <article aria-label={`Group ${g.name}`} data-group={g.name} className="overflow-hidden rounded-lg border bg-card">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3">
        <div className="min-w-0">
          <h3 className="flex flex-wrap items-baseline gap-x-3">
            <span className="font-mono text-[15px]">{g.name}</span>
            <span className="text-xs text-muted-foreground">{roleText(g)}</span>
            <span className="text-xs" title={g.size !== undefined ? "Kept at this size" : "Follows the load between min and max"}>
              {live} of {sizeText(g)} {g.size !== undefined ? "" : "(min–max)"}
            </span>
            {stale > 0 ? <span className="text-xs text-drift">{stale} out of date</span> : null}
          </h3>
          <p className="mt-0.5 truncate text-xs text-muted-foreground" title={placesText(g)}>
            {placesText(g)}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <p className="text-right text-xs" data-cost={g.name}>
            <span className="text-sm">{money(g.hourly, currency)}/h</span> now
            {g.unpriced ? <span className="text-muted-foreground"> (+{g.unpriced} unpriced)</span> : null}
            <br />
            <span className="text-muted-foreground">{money(g.month_cost, currency)} this month</span>
          </p>
          {rotatable(g) ? (
            <Button
              size="sm"
              variant={sure ? "destructive" : "outline"}
              disabled={busy || !c.connected || g.nodes.length === 0}
              title={c.connected ? `Replace every node of ${g.name}, one at a time, new before old` : `${c.host_name} isn't connected just now`}
              onClick={() => (sure ? void rotate() : setSure(true))}
              onBlur={() => setSure(false)}
              className="gap-2"
            >
              <RefreshCw />
              {sure ? `Rotate all of ${g.name}` : "Rotate group"}
            </Button>
          ) : null}
        </div>
      </header>
      {error ? (
        <div className="px-4 pt-3">
          <ErrorNote>{error}</ErrorNote>
        </div>
      ) : null}
      {note ? <p className="px-4 pt-3 text-xs text-muted-foreground">{note}</p> : null}
      {g.nodes.length === 0 ? (
        <p className="px-4 py-3 text-xs text-muted-foreground">No nodes{g.min === 0 ? ": it has nothing to do, and comes up again with work." : "."}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="text-left text-muted-foreground">
              <tr>
                <th className="px-4 py-2 font-normal">Node</th>
                <th className="px-2 py-2 font-normal">State</th>
                <th className="px-2 py-2 font-normal">Where</th>
                <th className="px-2 py-2 font-normal">Type</th>
                <th className="px-2 py-2 font-normal">Age</th>
                <th className="px-2 py-2 font-normal">Up to date</th>
                <th className="px-2 py-2 text-right font-normal">Per hour</th>
                <th className="px-4 py-2" />
              </tr>
            </thead>
            <tbody className="divide-y">
              {g.nodes.map((n) => (
                <NodeRow
                  key={n.name}
                  node={n}
                  currency={currency}
                  canRotate={rotatable(g) && c.connected && !busy}
                  onRotate={() => void rotate(n.name)}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="border-t px-4 py-3">
        {decisions.length === 0 ? (
          <p className="text-xs text-muted-foreground">The autoscaler hasn't had to do anything about {g.name} lately.</p>
        ) : (
          <Decisions decisions={decisions} />
        )}
      </div>
    </article>
  );
}

function NodeRow({ node: n, currency, canRotate, onRotate }: { node: GroupNode; currency: string; canRotate: boolean; onRotate: () => void }) {
  const look = nodeLook(n);
  const [sure, setSure] = useState(false);
  const now = Date.now() / 1000;
  // A node on its way out or not yet there isn't rotated again.
  const offered = !["creating", "replacing", "draining", "retiring", "removing", "dead"].includes(n.state);
  return (
    <tr data-node={n.name} className={cn(look.state === "reconciling" && "animate-breathe-bg")}>
      <td className="px-4 py-2 font-mono">
        <Dot state={look.state} className="mr-2 size-1.5 align-middle" />
        {n.name}
      </td>
      <td className="px-2 py-2">
        <Pill state={look.state}>{look.label}</Pill>
        {n.idle_since ? <span className="ml-2 text-muted-foreground">idle {duration(Math.max(0, now - n.idle_since))}</span> : null}
      </td>
      <td className="px-2 py-2 whitespace-nowrap">
        {providerLabel(n.provider)} <span className="font-mono text-muted-foreground">{n.location}</span>
      </td>
      <td className="px-2 py-2 font-mono whitespace-nowrap">{n.server_type || "—"}</td>
      <td className="px-2 py-2 whitespace-nowrap">{n.created ? duration(Math.max(0, now - n.created)) : "—"}</td>
      <td className="px-2 py-2">{n.up_to_date ? <span className="text-settled">Yes</span> : <span className="text-drift">No: {n.out_of_date}</span>}</td>
      <td className="px-2 py-2 text-right font-mono whitespace-nowrap">{n.hourly === undefined || n.hourly === null ? "—" : money(n.hourly, currency)}</td>
      <td className="px-4 py-2 text-right">
        {offered ? (
          <Button
            size="sm"
            variant={sure ? "destructive" : "ghost"}
            disabled={!canRotate}
            aria-label={sure ? `Rotate ${n.name} now` : `Rotate ${n.name}`}
            title={`Replace ${n.name}: a new node comes up first, then it's drained and goes`}
            onClick={() => (sure ? (setSure(false), onRotate()) : setSure(true))}
            onBlur={() => setSure(false)}
            className="h-7 px-2"
          >
            {sure ? "Rotate it" : "Rotate"}
          </Button>
        ) : null}
      </td>
    </tr>
  );
}

function Decisions({ decisions }: { decisions: Decision[] }) {
  const [all, setAll] = useState(false);
  const shown = all ? decisions : decisions.slice(0, SHOWN);
  return (
    <>
      <ul aria-label="What the autoscaler did" className="space-y-1 text-xs">
        {shown.map((d, i) => (
          <li key={`${d.at}-${i}`} data-reason={d.reason} className="grid grid-cols-[auto_6.5rem_9rem_minmax(0,1fr)] items-baseline gap-x-3">
            <Dot state={decisionState(d)} className="size-1.5" />
            <span className="text-muted-foreground" title={new Date(d.at * 1000).toLocaleString()}>
              {ago(d.at)}
            </span>
            <span className={cn("font-mono", d.type === "Warning" && "text-failed")}>{d.reason}</span>
            <span className={cn(d.type === "Warning" ? "text-failed" : "text-foreground")}>{d.message}</span>
          </li>
        ))}
      </ul>
      {decisions.length > SHOWN ? (
        <button type="button" onClick={() => setAll(!all)} className="mt-2 text-xs text-muted-foreground underline-offset-2 hover:underline">
          {all ? "Fewer" : `All ${decisions.length}`}
        </button>
      ) : null}
    </>
  );
}
