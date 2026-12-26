// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Work packages (ADR-0005): what uz drive works on, and who said so. The
// board has a column per state, each ordered by priority, the first to go
// first; a package's page (/work?wp=WP-N) has its body, its approval, its
// log with who made each move, and its links into the forge. What you can
// do shows only when you hold its permission: approve, drop, reorder,
// answer a parked decision, accept or reopen a review, propose. The API
// decides all of it and names you in the log; this only shows it.

import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { ArrowDown, ArrowLeft, ArrowUp, ExternalLink, Plus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Pill } from "@/components/console";
import { ErrorNote, Notice, problem, Section } from "@/components/layout";
import { get, post, useMe } from "@/lib/api";
import { Link, navigate, useLocation } from "@/lib/router";
import { cn } from "@/lib/utils";
import {
  columns,
  eventText,
  FORGE,
  isRepo,
  lastOf,
  linkHref,
  linkLabel,
  linkText,
  moves,
  packageKey,
  personName,
  REORDERED,
  reorder,
  sha256,
  STATE_LOOK,
  STATE_TEXT,
  workHref,
  WORK_STATES,
  type WorkDetail,
  type WorkEvent,
  type WorkPackage,
  type WorkState,
} from "@/lib/work";

/** How often a page looks again, while it's in view. */
const REFRESH_MS = 10_000;
/** The packages a closed column shows before "all of them". */
const SHOWN_CLOSED = 8;

const TEXTAREA =
  "w-full min-w-0 rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-xs outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 dark:bg-input/30";

/** Runs `look` now, every REFRESH_MS while the page is in view, and when it comes back into view. */
function useLooking(look: () => void, deps: unknown[]) {
  useEffect(() => {
    look();
    const again = () => document.visibilityState === "visible" && look();
    const t = setInterval(again, REFRESH_MS);
    document.addEventListener("visibilitychange", again);
    return () => {
      clearInterval(t);
      document.removeEventListener("visibilitychange", again);
    };
  }, deps);
}

export function Work() {
  const { me } = useMe();
  const { query } = useLocation();
  useEffect(() => {
    if (me && !me.user) navigate(`/login?next=${encodeURIComponent(location.pathname + location.search)}`, { replace: true });
  }, [me]);
  if (!me?.user) return null;
  const key = packageKey(query);
  return (
    <Section>
      <div className="wrap max-w-[1400px]">{key ? <PackagePage key={key} pkey={key} permissions={me.permissions} /> : <Board permissions={me.permissions} />}</div>
    </Section>
  );
}

function Board({ permissions }: { permissions?: string[] }) {
  const [packages, setPackages] = useState<WorkPackage[] | null>(null);
  const [error, setError] = useState<ReactNode>("");
  const [tick, setTick] = useState(0);
  const again = () => setTick((n) => n + 1);
  const [proposing, setProposing] = useState(false);
  const canPropose = Boolean(permissions?.includes("work.propose"));
  const canPlan = Boolean(permissions?.includes("work.plan"));

  useLooking(() => {
    get<{ packages: WorkPackage[] }>("/work")
      .then((l) => {
        setPackages(l.packages);
        setError("");
      })
      .catch((err: Error) => setError(problem(err)));
  }, [tick]);

  const cols = useMemo(() => columns(packages ?? []), [packages]);
  const repos = useMemo(() => [...new Set((packages ?? []).map((p) => p.repo))], [packages]);

  const move = async (state: WorkState, from: number, to: number) => {
    setError("");
    try {
      for (const change of reorder(cols[state], from, to)) {
        await post(`/work/${encodeURIComponent(change.key)}/plan`, { priority: change.priority });
      }
    } catch (err) {
      setError(problem(err));
    } finally {
      again();
    }
  };

  return (
    <>
      <div className="mb-6 flex flex-wrap items-baseline justify-between gap-3">
        <h1 className="text-xl">Work packages</h1>
        <p className="max-w-[70ch] text-xs text-muted-foreground">
          What drive works on, one package at a time: approved into the backlog, taken by priority, parked when it needs an answer, handed in
          for review. Every move names who made it. This page looks again every ten seconds.
        </p>
      </div>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {canPropose ? (
        proposing ? (
          <ProposeForm repos={repos} onCancel={() => setProposing(false)} />
        ) : (
          <Button size="sm" variant="outline" className="mb-4 gap-2" onClick={() => setProposing(true)}>
            <Plus />
            Propose a package
          </Button>
        )
      ) : null}
      {packages === null && !error ? <p className="text-muted-foreground">Loading the board…</p> : null}
      {packages !== null ? (
        <div className="-mx-4 overflow-x-auto px-4 pb-2">
          <div className="grid auto-cols-[minmax(15rem,1fr)] grid-flow-col gap-3" aria-label="The board">
            {WORK_STATES.map((s) => (
              <Column key={s} state={s} packages={cols[s]} reorderable={canPlan && REORDERED.includes(s)} onMove={(from, to) => void move(s, from, to)} />
            ))}
          </div>
        </div>
      ) : null}
    </>
  );
}

function Column({
  state,
  packages,
  reorderable,
  onMove,
}: {
  state: WorkState;
  packages: WorkPackage[];
  reorderable: boolean;
  onMove: (from: number, to: number) => void;
}) {
  const closed = state === "done" || state === "dropped";
  const [all, setAll] = useState(false);
  const shown = closed && !all ? packages.slice(0, SHOWN_CLOSED) : packages;
  return (
    <section aria-label={STATE_TEXT[state].label} data-column={state} className="flex min-w-0 flex-col rounded-lg border bg-muted/30">
      <header className="border-b px-3 py-2">
        <h2 className="flex items-baseline justify-between gap-2 text-sm">
          {STATE_TEXT[state].label}
          <span className="text-xs text-muted-foreground">{packages.length}</span>
        </h2>
        <p className="text-xs text-muted-foreground">{STATE_TEXT[state].hint}</p>
      </header>
      <ol className="flex flex-col gap-2 p-2">
        {shown.map((p, i) => (
          <li key={p.key} data-package={p.key} className="rounded-md border bg-card px-3 py-2 text-sm">
            <Link href={workHref(p.key)} className="block hover:underline">
              <span className="mr-2 font-mono text-xs text-muted-foreground">{p.key}</span>
              {p.title}
            </Link>
            <div className="mt-1 flex items-center justify-between gap-2 text-xs text-muted-foreground">
              <span className="truncate font-mono" title={`Priority ${p.priority}, in ${p.repo}`}>
                {p.repo} · {p.priority}
                {p.drafted_with ? (
                  <span className="ml-1 font-sans" title={`Drafted by ${p.drafted_with} from its issues`} data-testid="drafted-mark">
                    · drafted
                  </span>
                ) : null}
              </span>
              {reorderable && packages.length > 1 ? (
                <span className="flex shrink-0 gap-1">
                  <Button
                    size="icon-xs"
                    variant="ghost"
                    disabled={i === 0}
                    aria-label={`Move ${p.key} up`}
                    title="Sooner"
                    onClick={() => onMove(i, i - 1)}
                  >
                    <ArrowUp />
                  </Button>
                  <Button
                    size="icon-xs"
                    variant="ghost"
                    disabled={i === packages.length - 1}
                    aria-label={`Move ${p.key} down`}
                    title="Later"
                    onClick={() => onMove(i, i + 1)}
                  >
                    <ArrowDown />
                  </Button>
                </span>
              ) : null}
            </div>
          </li>
        ))}
        {packages.length === 0 ? <li className="px-1 py-2 text-xs text-muted-foreground">None.</li> : null}
      </ol>
      {closed && packages.length > SHOWN_CLOSED ? (
        <button type="button" onClick={() => setAll(!all)} className="px-3 pb-2 text-left text-xs text-muted-foreground hover:underline">
          {all ? "Fewer" : `All ${packages.length}`}
        </button>
      ) : null}
    </section>
  );
}

function ProposeForm({ repos, onCancel }: { repos: string[]; onCancel: () => void }) {
  const [title, setTitle] = useState("");
  const [repo, setRepo] = useState(repos[0] ?? "");
  const [body, setBody] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ReactNode>("");
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return setError("A package needs a title.");
    if (!isRepo(repo)) return setError("The repository is owner/name on the forge, e.g. uzcode/uzcode.");
    setBusy(true);
    setError("");
    try {
      const made = await post<WorkPackage>("/work", { title: title.trim(), repo: repo.trim(), body });
      navigate(workHref(made.key));
    } catch (err) {
      setError(problem(err));
      setBusy(false);
    }
  };
  return (
    <form aria-label="Propose a package" onSubmit={(e) => void submit(e)} className="mb-6 max-w-[760px] space-y-3 rounded-lg border bg-card p-4">
      <h2 className="text-base">Propose a package</h2>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      <label className="block text-xs text-muted-foreground">
        Title
        <Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="What it's about, in a line" className="mt-1" />
      </label>
      <label className="block text-xs text-muted-foreground">
        Repository
        <Input value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="owner/name" list="work-repos" className="mt-1 font-mono" />
        <datalist id="work-repos">
          {repos.map((r) => (
            <option key={r} value={r} />
          ))}
        </datalist>
      </label>
      <label className="block text-xs text-muted-foreground">
        The prompt: what drive is to do, and what done means
        <textarea value={body} onChange={(e) => setBody(e.target.value)} rows={8} className={cn(TEXTAREA, "mt-1")} />
      </label>
      <div className="flex gap-2">
        <Button type="submit" size="sm" disabled={busy}>
          Propose it
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
      </div>
      <p className="text-xs text-muted-foreground">It starts as a proposal: nothing runs until someone approves this body.</p>
    </form>
  );
}

function PackagePage({ pkey, permissions }: { pkey: string; permissions?: string[] }) {
  const [wp, setWp] = useState<WorkDetail | null>(null);
  const [error, setError] = useState<ReactNode>("");
  const [tick, setTick] = useState(0);
  const again = () => setTick((n) => n + 1);

  useLooking(() => {
    get<WorkDetail>(`/work/${encodeURIComponent(pkey)}`)
      .then((d) => {
        setWp(d);
        setError("");
      })
      .catch((err: Error) => setError(problem(err)));
  }, [pkey, tick]);

  return (
    <div className="max-w-[900px]">
      <Link href={workHref()} className="mb-4 inline-flex items-center gap-1 text-xs text-muted-foreground hover:underline">
        <ArrowLeft className="size-3" /> The board
      </Link>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {wp === null && !error ? <p className="text-muted-foreground">Loading {pkey}…</p> : null}
      {wp ? <PackageView wp={wp} permissions={permissions} onChanged={again} /> : null}
    </div>
  );
}

function PackageView({ wp, permissions, onChanged }: { wp: WorkDetail; permissions?: string[]; onChanged: () => void }) {
  const may = moves(wp.state, permissions);
  const who = (id: string | null) => personName(wp.people, id);
  const decision = wp.state === "parked" ? lastOf(wp.events, "decision") : null;
  const summary = wp.state === "review" ? lastOf(wp.events, "summary") : null;
  return (
    <article aria-label={wp.key} data-package={wp.key} data-state={wp.state}>
      <header className="mb-4">
        <h1 className="mb-2 text-xl">
          <span className="mr-3 font-mono text-base text-muted-foreground">{wp.key}</span>
          {wp.title}
        </h1>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
          <Pill state={STATE_LOOK[wp.state]}>{STATE_TEXT[wp.state].label}</Pill>
          <a href={`${FORGE}/${wp.repo}`} className="font-mono hover:underline">
            {wp.repo}
          </a>
          <span>priority {wp.priority}</span>
          <span title={new Date(wp.created_at).toLocaleString()}>
            proposed by {who(wp.created_by)} {when(wp.created_at)}
          </span>
        </div>
      </header>

      {wp.drafted_with ? (
        <Notice>
          <span data-testid="drafted">
            Drafted by <code>{wp.drafted_with}</code> from its issues: the words are a model's, written from issue text anyone could
            have put there. Read the body before approving it.
          </span>
        </Notice>
      ) : null}

      {decision ? (
        <Notice>
          <span className="block text-xs text-muted-foreground">Drive asks ({when(decision.at)}):</span>
          <span className="whitespace-pre-wrap" data-testid="question">
            {decision.body}
          </span>
        </Notice>
      ) : null}
      {may.answer && decision ? <Answer wp={wp} decision={decision} onChanged={onChanged} /> : null}

      {summary ? (
        <div className="mb-4 rounded-lg border bg-card px-4 py-3">
          <h2 className="mb-1 text-sm">Drive's summary</h2>
          <p className="text-sm whitespace-pre-wrap">{summary.body}</p>
        </div>
      ) : null}
      {may.accept ? <Review wp={wp} onChanged={onChanged} /> : null}

      <section aria-label="Body" className="mb-4 rounded-lg border bg-card">
        <h2 className="border-b px-4 py-2 text-sm">The prompt</h2>
        <div className="px-4 py-3 text-sm whitespace-pre-wrap" data-testid="body">
          {wp.body || <span className="text-muted-foreground">No body: the title is all of it.</span>}
        </div>
        <Approval wp={wp} who={who} canApprove={may.approve} onChanged={onChanged} />
      </section>

      {may.drop || may.plan ? (
        <div className="mb-6 flex flex-wrap items-start gap-6">
          {may.plan ? <Plan wp={wp} onChanged={onChanged} /> : null}
          {may.drop ? <Drop wp={wp} onChanged={onChanged} /> : null}
        </div>
      ) : null}

      <Links wp={wp} />
      <Log wp={wp} who={who} />
    </article>
  );
}

/** "3 min ago", from an RFC 3339 time. */
function when(at: string): string {
  const s = Math.max(0, Math.round((Date.now() - Date.parse(at)) / 1000));
  if (Number.isNaN(s)) return "";
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

/** Runs `act` (a POST to the package), then says what changed; its error stays in view. */
function useAct(onChanged: () => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ReactNode>("");
  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError("");
    try {
      await fn();
      return true;
    } catch (err) {
      setError(problem(err));
      return false;
    } finally {
      setBusy(false);
      onChanged();
    }
  };
  return { busy, error, act };
}

const path = (wp: WorkDetail, action: string) => `/work/${encodeURIComponent(wp.key)}/${action}`;

function Approval({ wp, who, canApprove, onChanged }: { wp: WorkDetail; who: (id: string | null) => string; canApprove: boolean; onChanged: () => void }) {
  const [sha, setSha] = useState("");
  const [sure, setSure] = useState(false);
  const { busy, error, act } = useAct(onChanged);
  useEffect(() => {
    let live = true;
    sha256(wp.body).then((s) => live && setSha(s), () => live && setSha(""));
    return () => {
      live = false;
    };
  }, [wp.body]);
  // What was shown is what's approved: the sha of the body on the page.
  const approve = () => act(() => post(path(wp, "approve"), { sha }));
  return (
    <div className="border-t px-4 py-3 text-xs" data-testid="approval">
      {wp.approved_by ? (
        <p>
          Approved by <span className="text-foreground">{who(wp.approved_by)}</span>
          {wp.approved_at ? <span title={new Date(wp.approved_at).toLocaleString()}> {when(wp.approved_at)}</span> : null}
          {wp.approved_sha ? (
            <>
              {" "}
              · body sha256 <code title={wp.approved_sha}>{wp.approved_sha.slice(0, 12)}</code>
              {sha && sha !== wp.approved_sha ? <span className="text-failed"> (the body has changed since)</span> : null}
            </>
          ) : null}
        </p>
      ) : (
        <p className="text-muted-foreground">{wp.state === "dropped" ? "Dropped before anyone approved it." : "Not approved yet: nothing runs until it is."}</p>
      )}
      {error ? (
        <div className="mt-2">
          <ErrorNote>{error}</ErrorNote>
        </div>
      ) : null}
      {canApprove ? (
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <Button
            size="sm"
            variant={sure ? "default" : "outline"}
            disabled={busy || !sha}
            onClick={() => (sure ? void approve().then(() => setSure(false)) : setSure(true))}
            onBlur={() => setSure(false)}
          >
            {sure ? `Approve ${wp.key} as it reads` : "Approve"}
          </Button>
          <span className="text-muted-foreground">
            Approving pins this body (sha256 <code>{sha.slice(0, 12)}</code>) under your name; drive runs what you read here.
          </span>
        </div>
      ) : null}
    </div>
  );
}

function Plan({ wp, onChanged }: { wp: WorkDetail; onChanged: () => void }) {
  const [priority, setPriority] = useState(String(wp.priority));
  const { busy, error, act } = useAct(onChanged);
  useEffect(() => setPriority(String(wp.priority)), [wp.priority]);
  const n = Number(priority);
  const ok = Number.isInteger(n) && Math.abs(n) <= 2_147_483_647;
  return (
    <form
      aria-label="Priority"
      className="text-xs"
      onSubmit={(e) => {
        e.preventDefault();
        if (ok && n !== wp.priority) void act(() => post(path(wp, "plan"), { priority: n }));
      }}
    >
      <label className="block text-muted-foreground">
        Priority (higher goes first)
        <span className="mt-1 flex gap-2">
          <Input type="number" value={priority} onChange={(e) => setPriority(e.target.value)} className="h-8 w-28" />
          <Button type="submit" size="sm" variant="outline" disabled={busy || !ok || n === wp.priority}>
            Set
          </Button>
        </span>
      </label>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
    </form>
  );
}

function Drop({ wp, onChanged }: { wp: WorkDetail; onChanged: () => void }) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const { busy, error, act } = useAct(onChanged);
  if (!open)
    return (
      <Button size="sm" variant="outline" className="mt-5" onClick={() => setOpen(true)}>
        Drop…
      </Button>
    );
  return (
    <form
      aria-label="Drop"
      className="min-w-[18rem] flex-1 text-xs"
      onSubmit={(e) => {
        e.preventDefault();
        void act(() => post(path(wp, "drop"), { reason: reason.trim() }));
      }}
    >
      <label className="block text-muted-foreground">
        Why it's dropped (for the log)
        <Input value={reason} onChange={(e) => setReason(e.target.value)} className="mt-1 h-8" autoFocus />
      </label>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      <div className="mt-2 flex gap-2">
        <Button type="submit" size="sm" variant="destructive" disabled={busy}>
          Drop {wp.key}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={() => setOpen(false)}>
          Keep it
        </Button>
      </div>
    </form>
  );
}

function Answer({ wp, decision, onChanged }: { wp: WorkDetail; decision: WorkEvent; onChanged: () => void }) {
  const [text, setText] = useState("");
  const { busy, error, act } = useAct(onChanged);
  const answer = (a: string) => act(() => post(path(wp, "answer"), { answer: a }));
  const options = decision.options ?? [];
  return (
    <section aria-label="Answer" className="mb-4 rounded-lg border bg-card px-4 py-3">
      <h2 className="mb-2 text-sm">Your answer</h2>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {options.length > 0 ? (
        <div className="mb-3 flex flex-wrap gap-2" role="group" aria-label="Options">
          {options.map((o) => (
            <Button key={o} size="sm" variant="outline" disabled={busy} onClick={() => void answer(o)} className="h-auto py-1.5 text-left whitespace-normal">
              {o}
            </Button>
          ))}
        </div>
      ) : null}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (text.trim()) void answer(text.trim());
        }}
      >
        <textarea
          aria-label="Answer in your own words"
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={3}
          placeholder={options.length > 0 ? "Or in your own words" : "Your answer"}
          className={TEXTAREA}
        />
        <div className="mt-2 flex items-center gap-3">
          <Button type="submit" size="sm" disabled={busy || !text.trim()}>
            Answer
          </Button>
          <span className="text-xs text-muted-foreground">It goes back to the backlog, your answer part of drive's input.</span>
        </div>
      </form>
    </section>
  );
}

function Review({ wp, onChanged }: { wp: WorkDetail; onChanged: () => void }) {
  const [reopening, setReopening] = useState(false);
  const [notes, setNotes] = useState("");
  const { busy, error, act } = useAct(onChanged);
  return (
    <section aria-label="Review" className="mb-4 rounded-lg border bg-card px-4 py-3">
      <h2 className="mb-2 text-sm">Your review</h2>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {reopening ? (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (notes.trim()) void act(() => post(path(wp, "reopen"), { notes: notes.trim() }));
          }}
        >
          <textarea
            aria-label="What's left"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            rows={4}
            placeholder="What's left, or what to do differently"
            className={TEXTAREA}
            autoFocus
          />
          <div className="mt-2 flex gap-2">
            <Button type="submit" size="sm" disabled={busy || !notes.trim()}>
              Reopen {wp.key}
            </Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => setReopening(false)}>
              Cancel
            </Button>
          </div>
        </form>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" disabled={busy} onClick={() => void act(() => post(path(wp, "accept")))}>
            Accept
          </Button>
          <Button size="sm" variant="outline" disabled={busy} onClick={() => setReopening(true)}>
            Reopen…
          </Button>
          <span className="text-xs text-muted-foreground">Look at its commits and session below first.</span>
        </div>
      )}
    </section>
  );
}

function Links({ wp }: { wp: WorkDetail }) {
  return (
    <section aria-label="Links" className="mb-6">
      <h2 className="mb-2 text-sm">Links</h2>
      {wp.links.length === 0 ? (
        <p className="text-xs text-muted-foreground">None yet: issues, pull requests, commits and sessions show here once linked.</p>
      ) : (
        <ul className="space-y-1 text-xs">
          {wp.links.map((l) => {
            const href = linkHref(l);
            const outside = href?.startsWith("http");
            return (
              <li key={`${l.kind}:${l.target}`} data-link={l.kind} className="grid grid-cols-[7rem_minmax(0,1fr)] gap-x-3">
                <span className="text-muted-foreground">{linkLabel(l)}</span>
                {href ? (
                  outside ? (
                    <a href={href} target="_blank" rel="noopener" className="inline-flex items-center gap-1 truncate font-mono text-primary-text hover:underline">
                      {linkText(l)}
                      <ExternalLink className="size-3 shrink-0" />
                    </a>
                  ) : (
                    <Link href={href} className="font-mono text-primary-text hover:underline">
                      {linkText(l)}
                    </Link>
                  )
                ) : (
                  <code className="truncate select-all" title="A uz session: open it with `uz agent session` on the machine it ran on">
                    {l.target}
                  </code>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

function Log({ wp, who }: { wp: WorkDetail; who: (id: string | null) => string }) {
  return (
    <section aria-label="Log">
      <h2 className="mb-2 text-sm">Log</h2>
      <ol className="space-y-3 border-l pl-4 text-sm">
        {wp.events.map((e) => (
          <li key={e.id} data-kind={e.kind} className="relative">
            <span className="absolute top-2 -left-[1.3rem] size-1.5 rounded-full bg-border-strong" aria-hidden="true" />
            <p className="text-xs text-muted-foreground">
              <span className="text-foreground">{who(e.actor)}</span> {eventText(e)}
              <span title={new Date(e.at).toLocaleString()}> · {when(e.at)}</span>
            </p>
            <EventBody e={e} />
          </li>
        ))}
      </ol>
    </section>
  );
}

/** Lines past this are folded until asked for. */
const FOLD = 6;

function EventBody({ e }: { e: WorkEvent }) {
  const [all, setAll] = useState(false);
  if (e.kind === "transition" && e.from_state === "proposal" && e.to_state === "backlog")
    return e.body ? <p className="text-xs text-muted-foreground">body sha256 <code>{e.body.slice(0, 12)}</code></p> : null;
  // The first one's body is the package's own, shown above.
  if (e.kind === "transition" && !e.from_state) return null;
  const lines = e.body.split("\n");
  const long = lines.length > FOLD;
  return (
    <>
      {e.body ? <p className="whitespace-pre-wrap">{long && !all ? lines.slice(0, FOLD).join("\n") + "\n…" : e.body}</p> : null}
      {long ? (
        <button type="button" onClick={() => setAll(!all)} className="text-xs text-muted-foreground hover:underline">
          {all ? "Less" : "All of it"}
        </button>
      ) : null}
      {e.options && e.options.length > 0 ? (
        <ul className="mt-1 list-disc pl-5 text-xs text-muted-foreground">
          {e.options.map((o) => (
            <li key={o}>{o}</li>
          ))}
        </ul>
      ) : null}
    </>
  );
}
