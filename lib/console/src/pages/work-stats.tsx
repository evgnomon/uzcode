// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// What the sessions on a work package took, on its page: the totals, a row
// for each session, and what a row has no room for (the tools, the
// subagents by kind, the jobs) below them.

import type { ReactNode } from "react";
import { counted, percent, shortModel, spell, tokens, took, type SessionStats, type Took } from "@/lib/work-stats";

const HEADS = ["Time", "Requests", "Tools", "Tokens in", "Cached", "Out", "Context", "Subagents", "Jobs"];

/** A session's cells, in the order of HEADS; "–" for what wasn't counted. */
function cells(t: Took): string[] {
  const known = (text: string) => (counted(t) ? text : "–");
  return [
    spell(t.ms),
    String(t.requests),
    String(t.calls),
    known(tokens(t.input)),
    known(`${percent(t.cached, t.input)}%`),
    known(tokens(t.output)),
    known(tokens(t.context)),
    String(t.subagents),
    known(String(t.jobs.all)),
  ];
}

function Tile({ name, value, note }: { name: string; value: string; note?: string }) {
  return (
    <div className="rounded-lg border bg-card px-3 py-2" data-tile={name}>
      <dt className="text-xs text-muted-foreground">{name}</dt>
      <dd className="font-mono text-base">{value}</dd>
      {note ? <dd className="text-xs text-muted-foreground">{note}</dd> : null}
    </div>
  );
}

function Detail({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[7rem_minmax(0,1fr)] gap-x-3">
      <dt className="text-muted-foreground">{name}</dt>
      <dd>{children}</dd>
    </div>
  );
}

export function Sessions({ sessions }: { sessions: SessionStats[] }) {
  if (sessions.length === 0) return null;
  const all = took(sessions);
  const known = counted(all);
  const workers = new Set(sessions.map((s) => s.worker).filter(Boolean)).size;
  const { jobs } = all;
  return (
    <section aria-label="Sessions" className="mb-6">
      <h2 className="mb-2 text-sm">What it took</h2>
      <dl className="mb-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
        <Tile name="Sessions" value={String(all.sessions)} note={workers ? `by ${workers} uz` : undefined} />
        <Tile name="Time at work" value={spell(all.ms)} note={known ? `${spell(all.modelMs)} on the model` : undefined} />
        <Tile name="Requests" value={String(all.requests)} note={`${all.calls} tool calls`} />
        <Tile
          name="Tokens"
          value={known ? tokens(all.input + all.output) : "–"}
          note={known ? `${percent(all.cached, all.input)}% from the cache` : "not recorded"}
        />
        <Tile
          name="Largest context"
          value={known ? tokens(all.context) : "–"}
          note={!known ? "not recorded" : all.window ? `${percent(all.context, all.window)}% of ${tokens(all.window)}` : undefined}
        />
        <Tile name="Written" value={known ? tokens(all.output) : "–"} note={known ? "tokens by the model" : "not recorded"} />
        <Tile name="Subagents" value={String(all.subagents)} note={all.kinds.some((k) => k.failed) ? "some without an answer" : undefined} />
        <Tile name="Jobs" value={known ? String(jobs.all) : "–"} note={!known ? "not recorded" : jobs.all ? `${jobs.atOnce} at once at most` : undefined} />
      </dl>

      <div className="mb-3 overflow-x-auto">
        <table className="w-full text-xs whitespace-nowrap">
          <thead>
            <tr className="border-b text-muted-foreground">
              <th className="py-1 pr-4 text-left font-normal">Session</th>
              <th className="py-1 pr-4 text-left font-normal">uz</th>
              <th className="py-1 pr-4 text-left font-normal">Model</th>
              {HEADS.map((h) => (
                <th key={h} className="py-1 pl-3 text-right font-normal">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="font-mono">
            {sessions.map((s) => (
              <tr key={s.session} className="border-b" data-session={s.session}>
                <td className="py-1 pr-4" title={`attached ${new Date(s.created_at).toLocaleString()}`}>
                  {s.session}
                </td>
                <td className="py-1 pr-4">{s.worker ?? "–"}</td>
                <td className="py-1 pr-4">{shortModel(s.agent)}</td>
                {cells(took([s])).map((cell, i) => (
                  <td key={HEADS[i]} className="py-1 pl-3 text-right">
                    {cell}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <dl className="space-y-1 text-xs">
        {all.tools.length ? (
          <Detail name="Tools">{all.tools.map((t) => `${t.name} ${t.calls}${t.failed ? ` (${t.failed} failed)` : ""}`).join(", ")}</Detail>
        ) : null}
        {all.kinds.map((k) => (
          <Detail key={k.name} name="Subagents">
            {k.count} {k.name}
            {k.failed ? `, ${k.failed} without an answer` : ""}: {k.requests} requests, {tokens(k.input)} in, {tokens(k.output)} out, largest context{" "}
            {tokens(k.context)}
          </Detail>
        ))}
        {jobs.all ? (
          <Detail name="Jobs">
            {jobs.background} started in the background, {jobs.outlived} ran past the timeout
            {jobs.killed ? `, ${jobs.killed} stopped` : ""}
            {jobs.failed ? `, ${jobs.failed} failed` : ""}
          </Detail>
        ) : null}
        {all.compactions ? <Detail name="Summed up">{all.compactions} times, to make room in the context</Detail> : null}
        {all.uncounted ? (
          <Detail name="Not recorded">
            tokens, context and jobs of {all.uncounted === all.sessions ? "these sessions" : `${all.uncounted} of the ${all.sessions} sessions`}: they ran before
            uz counted them
          </Detail>
        ) : null}
      </dl>
    </section>
  );
}
