// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Work packages (ADR-0005): what uz drive works on, and who said so. The
// board has a column per state, each ordered by priority, the first to go
// first; a card dragged to another column, or sent there from its "Move to"
// menu, makes the move between them, asking first for what it needs said.
// Or, asked for, it has them by the result they're for, the project uz takes
// next first, with the score that says why, in the states picked (what's done
// or dropped only when asked for). Both show one project when it's picked.
// A package that handed in a document links to its page (work-document.tsx).
// A package's page (/work?wp=WP-N) starts with what it waits for and the
// buttons that settle that; then it has its body, its parts, its approval, its log with
// who made each move, and its links into the forge. What you can do shows
// only when you hold its permission: approve, drop, reorder, answer a parked
// decision, accept or reopen a review, propose. The API decides all of it
// and names you in the log; this only shows it.

import { lazy, Suspense, useEffect, useId, useMemo, useRef, useState, type CSSProperties, type DragEvent, type FormEvent, type ReactNode } from "react";
import { ArrowDown, ArrowLeft, ArrowUp, ChevronDown, ExternalLink, FileText, Plus, X } from "lucide-react";
import { DropdownMenu } from "radix-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ErrorNote, Notice, problem, Section } from "@/components/layout";
import { get, post, useMe } from "@/lib/api";
import { documentHref, documentVersion } from "@/lib/document";
import { postsOnCtrlEnter } from "@/lib/keys";
import { links } from "@/lib/links";
import { Link, navigate, useLocation } from "@/lib/router";
import { cn } from "@/lib/utils";
import { amounts, dayText, parseTime, parseTokens, typedTime, typedTokens, usedText, type Budget, type WorkDay } from "@/lib/work-budget";
import { Sessions } from "@/pages/work-stats";
import {
  boardFilter,
  byProject,
  columns,
  droppedAt,
  eventText,
  filterHref,
  isRepo,
  lastOf,
  linkHref,
  linkLabel,
  linkText,
  moves,
  movesTo,
  NEEDS_HINT,
  NO_PROJECT,
  ofProject,
  OPEN_STATES,
  packageKey,
  heldOf,
  parseNeeds,
  personName,
  projectOptions,
  PROPOSAL_WORDS,
  proposedParts,
  REORDERED,
  reorder,
  sha256,
  STATE_TEXT,
  stateColour,
  textPieces,
  unapprovable,
  lifeText,
  workerOf,
  workHref,
  words,
  WORK_STATES,
  type BoardFilter,
  type MoveAct,
  type ProjectOption,
  type WorkBoard,
  type WorkDetail,
  type WorkEvent,
  type WorkPackage,
  type WorkProject,
  type WorkState,
} from "@/lib/work";

/** What reads Markdown comes only with a document. */
const DocumentPage = lazy(() => import("@/pages/work-document"));

/** How often a page looks again, while it's in view. */
const REFRESH_MS = 10_000;
/** The packages a closed column shows before "all of them". */
const SHOWN_CLOSED = 8;

const TEXTAREA =
  "w-full min-w-0 rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-xs outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 dark:bg-input/30";

/** A state's dot, in its colour; what's in progress pulses, unless its uz went silent. */
function StateDot({ state, silent, className }: { state: WorkState; silent?: boolean; className?: string }) {
  return (
    <span
      aria-hidden="true"
      data-dot={state}
      className={cn("inline-block size-2 shrink-0 rounded-full bg-(--wp)", state === "in_progress" && !silent && "animate-ring [--agent-glow:color-mix(in_srgb,var(--wp)_26%,transparent)]", className)}
      style={{ "--wp": stateColour(state) } as CSSProperties}
    />
  );
}

/** Where a package is, in the colour of its column. */
function StatePill({ state, silent }: { state: WorkState; silent?: boolean }) {
  return (
    <Badge
      variant="outline"
      data-pill={state}
      className="h-[22px] gap-1.5 border-(--wp)/35 bg-(--wp)/10 text-(--wp)"
      style={{ "--wp": stateColour(state) } as CSSProperties}
    >
      <StateDot state={state} silent={silent} className="size-1.5" />
      {STATE_TEXT[state].label}
    </Badge>
  );
}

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
  const version = key ? documentVersion(query) : null;
  if (key && version)
    return (
      <Section>
        <div className="wrap max-w-[1400px]">
          <Suspense fallback={<p className="text-muted-foreground">Loading the document…</p>}>
            <DocumentPage key={`${key}/${version}`} pkey={key} version={version} />
          </Suspense>
        </div>
      </Section>
    );
  return (
    <Section>
      <div className={cn("wrap", key ? "max-w-[1400px]" : "max-w-[1800px]")}>{key ? <PackagePage key={key} pkey={key} permissions={me.permissions} /> : <Board permissions={me.permissions} filter={boardFilter(query)} />}</div>
    </Section>
  );
}

/** A package's text, what it names made links (textPieces); all else in it is only text. */
function Named({ text, repo }: { text: string; repo: string | null }) {
  const look = "text-primary-text underline decoration-dotted underline-offset-2 [overflow-wrap:anywhere] hover:decoration-solid";
  return textPieces(text, repo).map((p, i) =>
    typeof p === "string" ? (
      p
    ) : p.href.startsWith("/") ? (
      <Link key={i} href={p.href} className={look}>
        {p.text}
      </Link>
    ) : (
      <a key={i} href={p.href} target="_blank" rel="noopener noreferrer" className={look}>
        {p.text}
      </a>
    ),
  );
}

/** A move under way: its dialog is open, or the API is deciding. */
type Moving = {
  wp: WorkPackage;
  act: MoveAct;
  to: WorkState;
  /** The API said no: the card is back where it was, the dialog says why. */
  refused?: boolean;
};

/** The board as it was last looked at, which a package's page goes back to. */
let lastBoard = workHref();

function Board({ permissions, filter }: { permissions?: string[]; filter: BoardFilter }) {
  const byState = filter.view === "state";
  const here = filterHref(filter);
  useEffect(() => {
    lastBoard = here;
  }, [here]);
  const [packages, setPackages] = useState<WorkPackage[] | null>(null);
  const [projects, setProjects] = useState<WorkProject[]>([]);
  const [blocked, setBlocked] = useState<Record<string, string[]>>({});
  const [waits, setWaits] = useState<Record<string, string[]>>({});
  const [day, setDay] = useState<WorkDay | null>(null);
  const [error, setError] = useState<ReactNode>("");
  /** Why the last move didn't happen; it stays until the next one. */
  const [refusal, setRefusal] = useState<ReactNode>("");
  const [tick, setTick] = useState(0);
  const again = () => setTick((n) => n + 1);
  const [proposing, setProposing] = useState(false);
  const [dragged, setDragged] = useState<WorkPackage | null>(null);
  const [moving, setMoving] = useState<Moving | null>(null);
  const canPropose = Boolean(permissions?.includes("work.propose"));
  const canPlan = Boolean(permissions?.includes("work.plan"));
  // The last look asked for: an older one's answer is from before a move.
  const looks = useRef(0);
  // A card in hand: the board holds still under it.
  const inHand = useRef(false);

  useLooking(() => {
    if (inHand.current) return;
    const n = ++looks.current;
    const latest = () => n === looks.current && !inHand.current;
    get<WorkBoard>("/work")
      .then((l) => {
        if (!latest()) return;
        setPackages(l.packages);
        setProjects(l.projects ?? []);
        setBlocked(l.blocked_by ?? {});
        setWaits(l.waits_for ?? {});
        setDay(l.day ?? null);
        setError("");
      })
      .catch((err: Error) => latest() && setError(problem(err)));
  }, [tick]);

  // A package being moved shows where it's going, until the API says no.
  const shown = useMemo(
    () => (packages ?? []).map((p) => (moving && !moving.refused && p.key === moving.wp.key ? { ...p, state: moving.to } : p)),
    [packages, moving],
  );
  // A project that's gone, or a link's that never was, hides nothing.
  const project = filter.project && ofProject(projects, filter.project).length > 0 ? filter.project : null;
  const own = useMemo(() => {
    if (!project) return shown;
    const keys = new Set(ofProject(projects, project).flatMap((p) => p.packages));
    return shown.filter((p) => keys.has(p.key));
  }, [shown, projects, project]);
  const cols = useMemo(() => columns(own), [own]);
  const repos = useMemo(() => [...new Set((packages ?? []).flatMap((p) => p.repo ?? []))], [packages]);

  const pickUp = (p: WorkPackage) => {
    // Nothing here may shift the cards (taking down the last refusal would):
    // the browser gives up a drag whose card moved from under the pointer.
    inHand.current = true;
    setDragged(p);
  };
  const letGo = () => {
    if (!inHand.current) return;
    inHand.current = false;
    setDragged(null);
    again();
  };

  /** What the API now has, shown before the next look. */
  const settle = (change: (p: WorkPackage) => WorkPackage) => {
    looks.current++;
    setPackages((ps) => ps && ps.map(change));
  };

  const refused = (p: WorkPackage, err: unknown) =>
    setRefusal(
      <>
        {p.key} stays in {STATE_TEXT[p.state].label.toLowerCase()}: {problem(err)}
      </>,
    );

  /** Moves the card at `from` in a column to `to`, both as shown: past the same card in the whole column, other projects' too. */
  const order = async (state: WorkState, from: number, to: number) => {
    const column = columns(shown)[state];
    const place = (i: number) => column.findIndex((q) => q.key === cols[state][i]?.key);
    const p = cols[state][from];
    const changes = reorder(column, place(from), place(to));
    if (!p || changes.length === 0) return;
    setRefusal("");
    const priorities = new Map(changes.map((c) => [c.key, c.priority]));
    settle((q) => ({ ...q, priority: priorities.get(q.key) ?? q.priority }));
    try {
      for (const change of changes) {
        await post(path(change, "plan"), { priority: change.priority });
      }
    } catch (err) {
      const was = new Map(column.map((q) => [q.key, q.priority]));
      settle((q) => ({ ...q, priority: was.get(q.key) ?? q.priority }));
      setRefusal(
        <>
          {p.key} stays where it was: {problem(err)}
        </>,
      );
    } finally {
      again();
    }
  };

  const done = (m: Moving) => {
    settle((p) => (p.key === m.wp.key ? { ...p, state: m.to } : p));
    setMoving((now) => (now?.wp.key === m.wp.key ? null : now));
    again();
  };

  /** Moves `wp` to `to`: accepting goes straight to the API, the rest ask first. */
  const move = async (wp: WorkPackage, to: WorkState) => {
    const act = movesTo(wp.state, permissions, wp.asked_ahead)[to];
    if (!act || act === "order") return;
    const m: Moving = { wp, act, to };
    setRefusal("");
    setMoving(m);
    if (act !== "accept") return;
    try {
      await post(path(wp, "accept"));
      done(m);
    } catch (err) {
      setMoving(null);
      refused(wp, err);
      again();
    }
  };

  const drop = (state: WorkState, gap: number) => {
    const p = dragged;
    letGo();
    if (!p) return;
    const from = cols[state].findIndex((q) => q.key === p.key);
    if (from >= 0) void order(state, from, droppedAt(from, gap));
    else void move(p, state);
  };

  const close = () => {
    const key = moving?.wp.key;
    setMoving(null);
    again();
    // Back to the card, for whoever came by keyboard.
    requestAnimationFrame(() => document.querySelector<HTMLElement>(`[data-package="${key}"] [data-move-to]`)?.focus());
  };

  const goes = dragged ? movesTo(dragged.state, permissions, dragged.asked_ahead) : {};

  return (
    <>
      <div className="mb-6 flex flex-wrap items-baseline justify-between gap-3">
        <h1 className="text-xl">Work packages</h1>
        <p className="max-w-[70ch] text-xs text-muted-foreground">
          {byState
            ? "Drag a card to another column to move it, or use its menu; every move names who made it."
            : "What drive works on, by the result it's for. It takes the project with the highest score first: its highest priority, a point for each day it has waited, and 2 more once it's started."}{" "}
          Each running uz takes one package at a time. This page looks again every ten seconds.
        </p>
        <nav aria-label="View" className="flex gap-3 text-xs">
          {[
            { text: "By state", href: filterHref({ ...filter, view: "state" }), on: byState },
            { text: "By result", href: filterHref({ ...filter, view: "result" }), on: !byState },
          ].map((v) => (
            <Link key={v.text} href={v.href} aria-current={v.on ? "page" : undefined} className={v.on ? "text-foreground" : "text-muted-foreground hover:underline"}>
              {v.text}
            </Link>
          ))}
        </nav>
      </div>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {refusal ? <Refusal>{refusal}</Refusal> : null}
      {day ? <Today day={day} canPlan={canPlan} onChanged={again} /> : null}
      {canPropose ? (
        proposing ? (
          <ProposeForm repos={repos} projects={projects.filter((p) => p.key && !p.closed).map((p) => p.title)} onCancel={() => setProposing(false)} />
        ) : (
          <Button size="sm" variant="outline" className="mb-4 gap-2" onClick={() => setProposing(true)}>
            <Plus />
            Propose a package
          </Button>
        )
      ) : null}
      {packages === null && !error ? <p className="text-muted-foreground">Loading the board…</p> : null}
      {packages !== null && packages.length > 0 ? <Filters filter={{ ...filter, project }} projects={projects} packages={own} /> : null}
      {packages !== null && !byState ? (
        <Projects packages={own} projects={projects} states={filter.states} blocked={blocked} waits={waits} permissions={permissions} onMove={(p, to) => void move(p, to)} />
      ) : null}
      {packages !== null && byState ? (
        <div className="-mx-4 overflow-x-auto px-4 pb-2">
          <div className="grid auto-cols-[minmax(15rem,1fr)] grid-flow-col gap-3" aria-label="The board">
            {WORK_STATES.map((s) => (
              <Column
                key={s}
                state={s}
                packages={cols[s]}
                waits={waits}
                permissions={permissions}
                reorderable={canPlan && REORDERED.includes(s)}
                onOrder={(from, to) => void order(s, from, to)}
                onMove={(p, to) => void move(p, to)}
                dragged={dragged?.key}
                moving={moving && !moving.refused ? moving.wp.key : undefined}
                takes={goes[s]}
                onPickUp={pickUp}
                onLetGo={letGo}
                onDrop={(gap) => drop(s, gap)}
              />
            ))}
          </div>
        </div>
      ) : null}
      {moving && moving.act !== "accept" ? (
        <MoveDialog
          key={`${moving.wp.key} ${moving.act}`}
          wp={moving.wp}
          act={moving.act}
          onMoved={() => done(moving)}
          onRefused={() => {
            setMoving((now) => now && { ...now, refused: true });
            again();
          }}
          onClose={close}
        />
      ) : null}
    </>
  );
}

/** The board by result: each project with why it goes when it does, and its packages in the states picked. */
function Projects({
  packages,
  projects,
  states: picked,
  blocked,
  waits,
  permissions,
  onMove,
}: {
  packages: WorkPackage[];
  projects: WorkProject[];
  states: readonly WorkState[];
  /** The packages each waits for, by key. */
  blocked: Record<string, string[]>;
  waits: Record<string, string[]>;
  permissions?: string[];
  onMove: (p: WorkPackage, to: WorkState) => void;
}) {
  const states = useMemo(() => new Map(packages.map((p) => [p.key, p.state])), [packages]);
  const groups = byProject(
    packages.filter((p) => picked.includes(p.state)),
    projects,
  );
  return (
    <div className="max-w-[1100px]">
      {packages.length === 0 ? <p className="text-sm text-muted-foreground">No packages yet.</p> : null}
      {packages.length > 0 && groups.length === 0 ? <p className="text-sm text-muted-foreground">No packages in the states picked.</p> : null}
      <ol className="space-y-4" aria-label="Projects">
        {groups.map(({ project, rows }) => {
          // Of all of them, shown or not.
          const all = project.packages.filter((k) => states.has(k));
          const done = all.filter((k) => states.get(k) === "done").length;
          return (
            <li key={project.key ?? project.packages[0]} data-project={project.key ?? project.packages[0]} className="rounded-lg border bg-card">
              <header className="flex flex-wrap items-baseline gap-x-3 gap-y-1 border-b px-4 py-2">
                {project.key ? (
                  <h2 className="text-base">
                    <span className="mr-2 font-mono text-xs text-muted-foreground">{project.key}</span>
                    {project.title}
                  </h2>
                ) : null}
                <p className="text-xs text-muted-foreground" data-testid="why">
                  {project.why}
                </p>
                {all.length > 1 ? (
                  <p className="ml-auto text-xs text-muted-foreground">
                    {done} of {all.length} done
                  </p>
                ) : null}
              </header>
              <ul className="divide-y">
                {rows.map(({ wp, depth }) => (
                  <li key={wp.key} data-package={wp.key} data-state={wp.state} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2 text-sm" style={{ paddingLeft: `${1 + depth * 1.5}rem` }}>
                    <StatePill state={wp.state} silent={wp.silent} />
                    <Link href={workHref(wp.key)} className="min-w-0 hover:underline">
                      <span className="mr-2 font-mono text-xs text-muted-foreground">{wp.key}</span>
                      {wp.title}
                    </Link>
                    <Worker wp={wp} className="text-xs text-muted-foreground" />
                    {blocked[wp.key] ? (
                      <span className="text-xs text-muted-foreground" data-testid="blocked">
                        after {blocked[wp.key]!.join(", ")}
                      </span>
                    ) : null}
                    <Needs needs={waits[wp.key] ? wp.needs : []} waits={waits[wp.key]} className="text-xs text-muted-foreground" />
                    <Held wp={wp} className="text-xs text-muted-foreground" />
                    <span className="ml-auto">
                      <MoveMenu wp={wp} permissions={permissions} onMove={(to) => onMove(wp, to)} />
                    </span>
                  </li>
                ))}
              </ul>
            </li>
          );
        })}
      </ol>
    </div>
  );
}

/** What the board shows: by result a button for each state, and in both views the project. It's in the address, so a reload or a link keeps it. */
function Filters({
  filter,
  projects,
  packages,
}: {
  filter: BoardFilter;
  projects: WorkProject[];
  /** Those of the project picked, in any state. */
  packages: WorkPackage[];
}) {
  const pick = (change: Partial<BoardFilter>) => navigate(filterHref({ ...filter, ...change }), { replace: true, stay: true });
  const every = filter.states.length === WORK_STATES.length;
  return (
    <div className={cn("mb-4 flex flex-wrap items-center gap-2", filter.view === "result" && "max-w-[1100px]")}>
      {filter.view === "result" ? (
        <div role="group" aria-label="States" className="flex flex-wrap gap-1">
          <Button variant={every ? "secondary" : "ghost"} size="sm" aria-pressed={every} data-show="all" onClick={() => pick({ states: every ? OPEN_STATES : WORK_STATES })}>
            All
          </Button>
          {WORK_STATES.map((s) => {
            const on = filter.states.includes(s);
            return (
              <Button
                key={s}
                variant={on ? "secondary" : "ghost"}
                size="sm"
                aria-pressed={on}
                data-show={s}
                onClick={() => pick({ states: on ? filter.states.filter((o) => o !== s) : [...filter.states, s] })}
                className={cn("gap-2", !on && "text-muted-foreground")}
              >
                <StateDot state={s} silent className="size-1.5" />
                {STATE_TEXT[s].label}
                <span className="font-mono text-xs text-muted-foreground">{packages.filter((p) => p.state === s).length}</span>
              </Button>
            );
          })}
        </div>
      ) : null}
      <ProjectPicker projects={projects} picked={filter.project} onPick={(project) => pick({ project })} className={filter.view === "result" ? "sm:ml-auto" : undefined} />
    </div>
  );
}

/** The project to show: type some of its name or key, and pick from what's left, with the arrows and Enter or a click. */
function ProjectPicker({ projects, picked, onPick, className }: { projects: WorkProject[]; picked: string | null; onPick: (project: string | null) => void; className?: string }) {
  const id = useId();
  const box = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);
  // Open while it has the focus.
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState("");
  // The option the arrows are on, by what it picks: a look at the board may
  // move it. Undefined is the first.
  const [on, setOn] = useState<string | null | undefined>();
  const options = projectOptions(projects, typed);
  const at = Math.max(0, options.findIndex((o) => o.value === on));
  const now = projectOptions(projects, "").find((o) => o.value === picked);
  const name = now ? `${now.key} ${now.title}`.trim() : "Every project";

  useEffect(() => {
    if (open) list.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
  }, [open, at]);

  const choose = (o: ProjectOption | undefined) => {
    if (!o) return;
    onPick(o.value);
    box.current?.blur();
  };
  const step = (by: number) => options.length > 0 && setOn(options[(at + by + options.length) % options.length]!.value);

  return (
    <div className={cn("relative w-full sm:w-80", className)}>
      <Input
        ref={box}
        role="combobox"
        aria-label="Project"
        aria-expanded={open}
        aria-controls={`${id}-list`}
        aria-autocomplete="list"
        aria-activedescendant={open && options.length > 0 ? `${id}-${at}` : undefined}
        autoComplete="off"
        spellCheck={false}
        value={open ? typed : name}
        placeholder={picked ? name : "Type to find a project"}
        onFocus={() => {
          setTyped("");
          setOn(picked);
          setOpen(true);
        }}
        onBlur={() => setOpen(false)}
        onChange={(e) => {
          setTyped(e.target.value);
          setOn(undefined);
        }}
        onKeyDown={(e) => {
          if (e.nativeEvent.isComposing) return;
          if (e.key === "ArrowDown") step(1);
          else if (e.key === "ArrowUp") step(-1);
          else if (e.key === "Enter") choose(options[at]);
          else if (e.key === "Escape") box.current?.blur();
          else return;
          e.preventDefault();
        }}
        className="h-8 truncate pr-8"
      />
      {picked && !open ? (
        <button
          type="button"
          aria-label="Show every project"
          title="Every project"
          onClick={() => onPick(null)}
          className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
        >
          <X className="size-4" />
        </button>
      ) : (
        <ChevronDown className="pointer-events-none absolute top-1/2 right-2 size-4 -translate-y-1/2 text-muted-foreground" />
      )}
      {open ? (
        <ul
          ref={list}
          id={`${id}-list`}
          role="listbox"
          aria-label="Projects to pick from"
          // A press here, its scrollbar too, leaves the focus in the box.
          onMouseDown={(e) => e.preventDefault()}
          className="absolute top-full left-0 z-40 mt-1 max-h-80 w-full overflow-y-auto rounded-md border bg-popover p-1 text-sm text-popover-foreground shadow-md"
        >
          {options.length === 0 ? (
            <li role="presentation" className="px-2 py-1.5 text-muted-foreground">
              No project matches “{typed.trim()}”.
            </li>
          ) : null}
          {options.map((o, i) => (
            <li
              key={o.value ?? ""}
              id={`${id}-${i}`}
              role="option"
              aria-selected={i === at}
              data-pick={o.value ?? "every"}
              onMouseMove={() => i !== at && setOn(o.value)}
              onClick={() => choose(o)}
              className={cn("flex cursor-pointer items-baseline gap-2 rounded-sm px-2 py-1.5", i === at && "bg-accent text-accent-foreground")}
            >
              {o.key ? <span className="shrink-0 font-mono text-xs text-muted-foreground">{o.key}</span> : null}
              <span className="min-w-0 [overflow-wrap:anywhere]">{o.title}</span>
              {o.closed ? <span className="ml-auto shrink-0 text-xs text-muted-foreground">finished</span> : null}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

/** What a uz has to have to take a package, and which of it no running uz has. */
function Needs({ needs = [], waits = [], className }: { needs?: string[]; waits?: string[]; className?: string }) {
  if (needs.length === 0) return null;
  return (
    <span className={className} data-testid="needs">
      needs <span className="font-mono text-foreground">{needs.join(", ")}</span>
      {waits.length > 0 ? (
        <span className="text-failed" data-testid="waits">
          {" "}
          · no running uz has {waits.join(", ")}
        </span>
      ) : null}
    </span>
  );
}

/** Until when a package waits, and for what. */
function Held({ wp, className }: { wp: WorkPackage; className?: string }) {
  const held = heldOf(wp);
  if (!held) return null;
  return (
    <span className={className} data-testid="held" title="uz takes it up by itself after that">
      waits until <time dateTime={held.until.toISOString()} className="text-foreground">{moment(held.until)}</time>, for: {held.what}
    </span>
  );
}

/** Which uz is on a package, or handed it in, in a sentence. */
const onIt = (p: WorkPackage) => (p.state === "in_progress" ? `The uz called ${workerOf(p)} ${p.silent ? "was" : "is"} on it` : `The uz called ${workerOf(p)} handed it in`);

/** Which uz is on a package and when it was last heard of, or which handed it in. */
function Worker({ wp, className }: { wp: WorkPackage; className?: string }) {
  const life = lifeText(wp);
  if (!workerOf(wp) && !life) return null;
  return (
    <span className={className} data-testid="worker" title={workerOf(wp) ? onIt(wp) : undefined}>
      {wp.state === "in_progress" ? "on it: " : "by "}
      <span className="font-mono text-foreground">{workerOf(wp) ?? "a uz with no name"}</span>
      {life ? (
        <span className={wp.silent ? "text-failed" : undefined} data-testid="life" title={new Date(wp.alive_at!).toLocaleString()}>
          {" "}
          · {life}
        </span>
      ) : null}
    </span>
  );
}

/** Why a move didn't happen, brought into view. */
function Refusal({ children }: { children: ReactNode }) {
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    box.current?.scrollIntoView({ block: "nearest" });
  }, [children]);
  return (
    <div ref={box} data-testid="refusal">
      <ErrorNote>{children}</ErrorNote>
    </div>
  );
}

/** What a move does, in the "Move to" menu, after the column's name. */
const MOVE_TEXT: Record<Exclude<MoveAct, "order">, string> = {
  approve: "approve it…",
  answer: "answer it…",
  reopen: "reopen it…",
  accept: "accept it",
  drop: "drop it…",
};

/** The moves dragging makes, for a keyboard or a phone; the arrows beside it have the order. */
function MoveMenu({ wp, permissions, onMove }: { wp: WorkPackage; permissions?: string[]; onMove: (to: WorkState) => void }) {
  const goes = movesTo(wp.state, permissions, wp.asked_ahead);
  const items = WORK_STATES.flatMap((to) => {
    const act = goes[to];
    return act && act !== "order" ? [{ to, act }] : [];
  });
  if (items.length === 0) return null;
  return (
    <DropdownMenu.Root modal={false}>
      <DropdownMenu.Trigger asChild>
        <Button size="xs" variant="ghost" data-move-to aria-label={`Move ${wp.key} to`} className="font-normal">
          Move to
          <ChevronDown />
        </Button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content
          align="end"
          sideOffset={4}
          collisionPadding={8}
          // A letter here isn't the page's shortcut (lib/keys.ts).
          onKeyDown={(e) => e.stopPropagation()}
          className="z-50 min-w-44 rounded-md border bg-popover p-1 text-sm text-popover-foreground shadow-md"
        >
          {items.map(({ to, act }) => (
            <DropdownMenu.Item
              key={to}
              onSelect={() => onMove(to)}
              className="flex cursor-pointer items-baseline justify-between gap-4 rounded-sm px-2 py-1.5 outline-none data-highlighted:bg-accent data-highlighted:text-accent-foreground"
            >
              <span className="flex items-center gap-2">
                <StateDot state={to} />
                {STATE_TEXT[to].label}
              </span>
              <span className="text-xs text-muted-foreground">{MOVE_TEXT[act]}</span>
            </DropdownMenu.Item>
          ))}
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}

const MOVE_TITLE: Record<Exclude<MoveAct, "order" | "accept">, (key: string) => string> = {
  approve: (key) => `Approve ${key} into the backlog`,
  answer: (key) => `Answer ${key}`,
  reopen: (key) => `Reopen ${key}`,
  drop: (key) => `Drop ${key}`,
};

/**
 * What a move needs said before it's made. A refused one keeps the dialog,
 * with the API's reason and the words typed so far.
 */
function MoveDialog({
  wp,
  act,
  onMoved,
  onRefused,
  onClose,
}: {
  wp: WorkPackage;
  act: MoveAct;
  onMoved: () => void;
  onRefused: () => void;
  onClose: () => void;
}) {
  const box = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = box.current;
    if (!d) return;
    if (!d.open) d.showModal();
    d.querySelector<HTMLElement>("textarea, input")?.focus();
    return () => d.close();
  }, []);
  // The body and the question as they are now, read once: what's approved
  // is what's shown, however the package changes meanwhile.
  const reads = act === "approve" || act === "answer";
  const [detail, setDetail] = useState<WorkDetail | null>(null);
  const [error, setError] = useState<ReactNode>("");
  useEffect(() => {
    if (!reads) return;
    const gone = new AbortController();
    get<WorkDetail>(`/work/${encodeURIComponent(wp.key)}`, gone.signal).then(setDetail, (err) => gone.signal.aborted || setError(problem(err)));
    return () => gone.abort();
  }, [wp.key, reads]);
  const changed = (ok: boolean) => (ok ? onMoved() : onRefused());
  const decision = detail && lastOf(detail.events, "decision");
  if (act === "order" || act === "accept") return null;
  return (
    <dialog
      ref={box}
      aria-labelledby="move-title"
      data-move={act}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onKeyDown={(e) => e.stopPropagation()}
      className="m-auto max-h-[calc(100dvh-2rem)] w-[min(44rem,calc(100vw-2rem))] overflow-y-auto rounded-lg border bg-card p-4 text-sm text-card-foreground shadow-2xl backdrop:bg-black/50"
    >
      <header className="mb-3 flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 id="move-title" className="text-base">
            {MOVE_TITLE[act](wp.key)}
          </h2>
          <p className="text-xs text-muted-foreground">{wp.title}</p>
        </div>
        <Button size="icon-xs" variant="ghost" aria-label="Close" onClick={onClose}>
          <X />
        </Button>
      </header>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {reads && !detail && !error ? <p className="text-muted-foreground">Loading {wp.key}…</p> : null}
      {act === "approve" && detail ? <ApproveForm wp={detail} onChanged={changed} onCancel={onClose} /> : null}
      {act === "answer" && detail ? (
        <>
          {decision ? <Question decision={decision} repo={wp.repo} /> : null}
          <Answer wp={detail} decision={decision} onChanged={changed} />
        </>
      ) : null}
      {act === "reopen" ? <ReopenForm wp={wp} onChanged={changed} onCancel={onClose} /> : null}
      {act === "drop" ? <DropForm wp={wp} onChanged={changed} onCancel={onClose} /> : null}
    </dialog>
  );
}

/** The whole body, its sha256, and the button that approves that body and no other. */
function ApproveForm({ wp, onChanged, onCancel }: { wp: WorkDetail; onChanged: (ok: boolean) => void; onCancel: () => void }) {
  const approval = useApproval(wp);
  const empty = unapprovable(wp);
  const { busy, error, act } = useAct(onChanged);
  return (
    <>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      <Drafted wp={wp} />
      <Body wp={wp} className="rounded-md border bg-background" />
      <PartsRead wp={wp} shas={approval?.parts} />
      {empty ? (
        <Unapprovable why={empty} />
      ) : (
        <p className="mt-3 text-xs text-muted-foreground">
          Approving pins this body under your name; drive runs what you read here. Its sha256:{" "}
          <code className="break-all" data-testid="sha">
            {approval?.sha}
          </code>
        </p>
      )}
      <div className="mt-3 flex gap-2">
        {empty ? null : (
          <Button
            size="sm"
            disabled={busy || !approval}
            onClick={(e) => {
              // The second click of a double one was for the button that
              // opened this, not a yes to what it shows.
              if (e.detail > 1) return;
              void act(() => post(path(wp, "approve"), approval));
            }}
          >
            {approveText(wp)}
          </Button>
        )}
        <Button size="sm" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </>
  );
}

function Column({
  state,
  packages,
  waits,
  permissions,
  reorderable,
  onOrder,
  onMove,
  dragged,
  moving,
  takes,
  onPickUp,
  onLetGo,
  onDrop,
}: {
  state: WorkState;
  packages: WorkPackage[];
  /** What packages need that no running uz has, by key. */
  waits: Record<string, string[]>;
  permissions?: string[];
  reorderable: boolean;
  onOrder: (from: number, to: number) => void;
  onMove: (p: WorkPackage, to: WorkState) => void;
  /** The card in hand, whichever column it's from. */
  dragged?: string;
  /** The card on its way, shown where it's going. */
  moving?: string;
  /** What dropping the card in hand here does; unset, it can't be. */
  takes?: MoveAct;
  onPickUp: (p: WorkPackage) => void;
  onLetGo: () => void;
  /** Dropped here, before the card at `gap`. */
  onDrop: (gap: number) => void;
}) {
  const closed = state === "done" || state === "dropped";
  const [all, setAll] = useState(false);
  const shown = closed && !all ? packages.slice(0, SHOWN_CLOSED) : packages;
  const list = useRef<HTMLOListElement>(null);
  // Where the card in hand would land; null while it's elsewhere.
  const [over, setOver] = useState<number | null>(null);
  const gap = takes ? over : null;
  const gapAt = (e: DragEvent) => {
    const cards = [...(list.current?.querySelectorAll("[data-package]") ?? [])].map((c) => c.getBoundingClientRect());
    const at = cards.findIndex((r) => e.clientY < r.top + r.height / 2);
    return at < 0 ? cards.length : at;
  };
  return (
    <section
      aria-label={STATE_TEXT[state].label}
      data-column={state}
      data-takes={takes}
      onDragOver={(e) => {
        if (!takes) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = "move";
        setOver(gapAt(e));
      }}
      onDragLeave={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOver(null);
      }}
      onDrop={(e) => {
        if (!takes) return;
        e.preventDefault();
        setOver(null);
        onDrop(gapAt(e));
      }}
      className={cn(
        "flex min-w-0 flex-col rounded-lg border bg-muted/30",
        takes && "border-primary ring-2 ring-primary/40",
        gap !== null && "bg-agent-soft",
      )}
    >
      <header className="border-b px-3 py-2">
        <h2 className="flex items-center gap-2 text-sm">
          <StateDot state={state} />
          {STATE_TEXT[state].label}
          <span className="ml-auto text-xs text-muted-foreground">{packages.length}</span>
        </h2>
        <p className="text-xs text-muted-foreground">{STATE_TEXT[state].hint}</p>
      </header>
      <ol ref={list} className="flex flex-col gap-2 p-2">
        {shown.map((p, i) => (
          <li
            key={p.key}
            data-package={p.key}
            draggable={!moving && Object.keys(movesTo(p.state, permissions)).length > 0}
            onDragStart={(e) => {
              e.dataTransfer.setData("text/plain", p.key);
              e.dataTransfer.effectAllowed = "move";
              onPickUp(p);
            }}
            onDragEnd={onLetGo}
            className={cn(
              "rounded-md border bg-card px-3 py-2 text-sm",
              (p.key === dragged || p.key === moving) && "opacity-50",
              // A line where it would land, in the gap so nothing shifts.
              takes === "order" && gap === i && "shadow-[0_-5px_0_-2px_var(--primary)]",
              takes === "order" && gap === shown.length && i === shown.length - 1 && "shadow-[0_5px_0_-2px_var(--primary)]",
            )}
          >
            <Link href={workHref(p.key)} draggable={false} className="block hover:underline">
              <span className="mr-2 font-mono text-xs text-muted-foreground">{p.key}</span>
              {p.title}
            </Link>
            <Worker wp={p} className="mt-1 block text-xs text-muted-foreground [overflow-wrap:anywhere]" />
            <Needs needs={p.needs} waits={waits[p.key]} className="mt-1 block text-xs text-muted-foreground [overflow-wrap:anywhere]" />
            <Held wp={p} className="mt-1 block text-xs text-muted-foreground [overflow-wrap:anywhere]" />
            {p.document ? (
              <Link href={documentHref(p.key, p.document)} draggable={false} data-testid="document" className="mt-1 inline-flex items-center gap-1 text-xs text-primary-text hover:underline">
                <FileText className="size-3" /> Document
              </Link>
            ) : null}
            <div className="mt-1 flex flex-wrap items-center gap-x-2 text-xs text-muted-foreground">
              <span className="truncate font-mono" title={p.repo ? `Priority ${p.priority}, in ${p.repo}` : `Priority ${p.priority}`}>
                {p.repo ? `${p.repo} · ` : ""}
                {p.priority}
                {p.drafted_with ? (
                  <span className="ml-1 font-sans" title={`Drafted by ${p.drafted_with} from its issues`} data-testid="drafted-mark">
                    · drafted
                  </span>
                ) : null}
              </span>
              <span className="ml-auto flex shrink-0 items-center gap-1">
                <MoveMenu wp={p} permissions={permissions} onMove={(to) => onMove(p, to)} />
                {reorderable && packages.length > 1 ? (
                  <>
                    <Button
                      size="icon-xs"
                      variant="ghost"
                      disabled={i === 0}
                      aria-label={`Move ${p.key} up`}
                      title="Sooner"
                      onClick={() => onOrder(i, i - 1)}
                    >
                      <ArrowUp />
                    </Button>
                    <Button
                      size="icon-xs"
                      variant="ghost"
                      disabled={i === packages.length - 1}
                      aria-label={`Move ${p.key} down`}
                      title="Later"
                      onClick={() => onOrder(i, i + 1)}
                    >
                      <ArrowDown />
                    </Button>
                  </>
                ) : null}
              </span>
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

function ProposeForm({ repos, projects, onCancel }: { repos: string[]; projects: string[]; onCancel: () => void }) {
  const [project, setProject] = useState("");
  // The key of one there is would do too; people know it by its result.
  const [title, setTitle] = useState("");
  const [repo, setRepo] = useState("");
  const [body, setBody] = useState("");
  // The prompt is all it needs; the rest shows when asked for.
  const [more, setMore] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ReactNode>("");
  const long = words(body) > PROPOSAL_WORDS;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (long) return setError(`Say it in ${PROPOSAL_WORDS} words: what is different once it's done, and how that shows. Drive works out the rest.`);
    if (!title.trim() && !body.trim()) return setError("Say what drive is to do: the prompt is all a package needs.");
    if (repo.trim() && !isRepo(repo)) return setError("The repository is owner/name on the forge, e.g. uzcode/uzcode.");
    setBusy(true);
    setError("");
    try {
      const made = await post<WorkPackage>("/work", { title: title.trim() || null, repo: repo.trim() || null, body, project: project.trim() || null });
      navigate(workHref(made.key));
    } catch (err) {
      setError(problem(err));
      setBusy(false);
    }
  };
  return (
    <form aria-label="Propose a package" onKeyDown={postsOnCtrlEnter} onSubmit={(e) => void submit(e)} className="mb-6 max-w-[760px] space-y-3 rounded-lg border bg-card p-4">
      <h2 className="text-base">Propose a package</h2>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      <label className="block text-xs text-muted-foreground">
        The prompt: what is wrong today, what is true after, what must not happen, and how it shows
        <textarea value={body} onChange={(e) => setBody(e.target.value)} rows={8} className={cn(TEXTAREA, "mt-1")} />
        <span data-testid="words" className={cn("mt-1 block", long && "text-failed")}>
          {words(body)} of {PROPOSAL_WORDS} words
        </span>
      </label>
      {more ? (
        <>
          <label className="block text-xs text-muted-foreground">
            Title (optional: drive finds one)
            <Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="What it's about, in a line" className="mt-1" autoFocus />
          </label>
          <label className="block text-xs text-muted-foreground">
            Repository (optional: drive finds it from the prompt)
            <Input value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="owner/name" list="work-repos" className="mt-1 font-mono" />
            <datalist id="work-repos">
              {repos.map((r) => (
                <option key={r} value={r} />
              ))}
            </datalist>
          </label>
          <label className="block text-xs text-muted-foreground">
            The result it's for (optional: packages with the same one form a project)
            <Input value={project} onChange={(e) => setProject(e.target.value)} placeholder="Pages load fast" list="work-projects" className="mt-1" />
            <datalist id="work-projects">
              {projects.map((p) => (
                <option key={p} value={p} />
              ))}
            </datalist>
          </label>
        </>
      ) : (
        <Button type="button" size="xs" variant="ghost" className="gap-1 font-normal text-muted-foreground" onClick={() => setMore(true)}>
          <ChevronDown />
          Title and repository (optional)
        </Button>
      )}
      <div className="flex gap-2">
        <Button type="submit" size="sm" disabled={busy} title="Ctrl+Enter">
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
      <Link href={lastBoard} className="mb-4 inline-flex items-center gap-1 text-xs text-muted-foreground hover:underline">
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
      <Blockers wp={wp} permissions={permissions} onChanged={onChanged} />
      <header className="mb-4">
        <h1 className="mb-2 text-xl">
          <span className="mr-3 font-mono text-base text-muted-foreground">{wp.key}</span>
          {wp.title}
        </h1>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
          <StatePill state={wp.state} silent={wp.silent} />
          <Worker wp={wp} />
          {wp.repo ? (
            <a href={`${links().forge}/${wp.repo}`} className="font-mono hover:underline">
              {wp.repo}
            </a>
          ) : null}
          <span>priority {wp.priority}</span>
          {usedText(wp) ? (
            <span data-testid="used" title="Working time and tokens of all its turns. Past its budget drive parks it and asks how to go on.">
              {usedText(wp)}
            </span>
          ) : null}
          <Needs needs={wp.needs} waits={wp.waits_for} />
          <Held wp={wp} />
          <span title={new Date(wp.created_at).toLocaleString()}>
            proposed by {who(wp.created_by)} {when(wp.created_at)}
          </span>
        </div>
        {wp.part_of || wp.in_project?.key ? (
          <p className="mt-2 text-xs text-muted-foreground" data-testid="belongs">
            {wp.part_of ? (
              <>
                Part of{" "}
                <Link href={workHref(wp.part_of)} className="font-mono text-primary-text hover:underline">
                  {wp.part_of}
                </Link>
                {wp.in_project?.key ? ", for " : ""}
              </>
            ) : (
              "For "
            )}
            {wp.in_project?.key ? (
              <>
                <span className="text-foreground">{wp.in_project.title}</span> ({wp.in_project.why})
              </>
            ) : null}
          </p>
        ) : null}
      </header>

      <Drafted wp={wp} />
      <Documents wp={wp} />

      {decision ? <Question decision={decision} repo={wp.repo} /> : null}
      {may.answer && decision ? <Answer wp={wp} decision={decision} onChanged={onChanged} /> : null}

      {summary ? (
        <div className="mb-4 rounded-lg border bg-card px-4 py-3">
          <h2 className="mb-1 text-sm">Drive's summary</h2>
          <p className="text-sm whitespace-pre-wrap" data-testid="summary">
            <Named text={summary.body} repo={wp.repo} />
          </p>
        </div>
      ) : null}
      {may.accept ? <Review wp={wp} onChanged={onChanged} /> : null}

      <section aria-label="Body" className="mb-4 rounded-lg border bg-card">
        <h2 className="border-b px-4 py-2 text-sm">The prompt</h2>
        <Body wp={wp} />
        <Approval wp={wp} who={who} canApprove={may.approve} onChanged={onChanged} />
      </section>

      {may.drop || may.plan ? (
        <div className="mb-6 flex flex-wrap items-start gap-6">
          {may.plan ? <Plan wp={wp} onChanged={onChanged} /> : null}
          {may.plan ? <PlanNeeds wp={wp} onChanged={onChanged} /> : null}
          {may.plan ? <PlanWait wp={wp} onChanged={onChanged} /> : null}
          {may.plan && usedText(wp) ? <PlanBudget wp={wp} onChanged={onChanged} /> : null}
          {may.drop ? <Drop wp={wp} onChanged={onChanged} /> : null}
        </div>
      ) : null}

      <Parts wp={wp} />
      <Sessions sessions={wp.sessions ?? []} />
      <Links wp={wp} />
      <Log wp={wp} who={who} />
      {may.comment ? <Comment wp={wp} reopens={may.accept} onChanged={onChanged} /> : null}
    </article>
  );
}

/** What a package waits for, first on its page: each with what settles it right there. */
function Blockers({ wp, permissions, onChanged }: { wp: WorkDetail; permissions?: string[]; onChanged: () => void }) {
  const blockers = wp.blockers ?? [];
  if (blockers.length === 0 || wp.state === "in_progress" || wp.state === "review") return null;
  return (
    <section aria-label="Waits for" className="mb-6 rounded-lg border border-drift bg-muted/30 p-4">
      <h2 className="mb-3 text-base">
        {wp.key} waits for {blockers.length === 1 ? "this one" : `these ${blockers.length}`}
      </h2>
      <div className="space-y-3">
        {blockers.map((b) => (
          <Blocker key={b.key} of={b} permissions={permissions} onChanged={onChanged} />
        ))}
      </div>
    </section>
  );
}

/** What there is to say about a blocker that takes nothing from a person. */
const GOES_BY_ITSELF: Partial<Record<WorkState, string>> = {
  backlog: "It's approved: drive takes it when it's its turn.",
  in_progress: "Drive is on it.",
};

function Blocker({ of, permissions, onChanged }: { of: WorkPackage; permissions?: string[]; onChanged: () => void }) {
  const [b, setB] = useState<WorkDetail | null>(null);
  const [error, setError] = useState<ReactNode>("");
  const [tick, setTick] = useState(0);
  useLooking(() => {
    get<WorkDetail>(`/work/${encodeURIComponent(of.key)}`)
      .then((d) => {
        setB(d);
        setError("");
      })
      .catch((err: Error) => setError(problem(err)));
  }, [of.key, tick]);
  const changed = () => {
    setTick((n) => n + 1);
    onChanged();
  };
  const state = b?.state ?? of.state;
  const may = moves(state, permissions);
  const decision = b && state === "parked" ? lastOf(b.events, "decision") : null;
  const summary = b && state === "review" ? lastOf(b.events, "summary") : null;
  const waits = b?.blockers ?? [];
  return (
    <div data-blocker={of.key} data-state={state} className="rounded-md border bg-card p-3">
      <h3 className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
        <StatePill state={state} />
        <Link href={workHref(of.key)} className="hover:underline">
          <span className="mr-2 font-mono text-xs text-muted-foreground">{of.key}</span>
          {b?.title ?? of.title}
        </Link>
      </h3>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {waits.length > 0 ? (
        <p className="mb-2 text-xs text-muted-foreground">
          It waits itself for{" "}
          {waits.map((w, i) => (
            <span key={w.key}>
              {i > 0 ? ", " : ""}
              <Link href={workHref(w.key)} className="font-mono text-primary-text hover:underline">
                {w.key}
              </Link>
            </span>
          ))}
          .
        </p>
      ) : null}
      {GOES_BY_ITSELF[state] ? <p className="text-xs text-muted-foreground">{GOES_BY_ITSELF[state]}</p> : null}
      {b && state === "proposal" ? (
        <>
          <Drafted wp={b} />
          <Body wp={b} className="px-0 py-0 pb-3" />
          <Approval wp={b} who={(id) => personName(b.people, id)} canApprove={may.approve} onChanged={changed} />
        </>
      ) : null}
      {decision ? <Question decision={decision} repo={b!.repo} /> : null}
      {decision && may.answer ? <Answer wp={b!} decision={decision} onChanged={changed} /> : null}
      {summary ? (
        <p className="mb-3 text-sm whitespace-pre-wrap">
          <Named text={summary.body} repo={b!.repo} />
        </p>
      ) : null}
      {b && may.accept ? <Review wp={b} onChanged={changed} /> : null}
    </div>
  );
}

/** A package's parts, each with where it is. */
function Parts({ wp }: { wp: WorkDetail }) {
  const parts = wp.parts ?? [];
  if (parts.length === 0) return null;
  return (
    <section aria-label="Parts" className="mb-6">
      <h2 className="mb-2 text-sm">Its parts</h2>
      <ul className="space-y-1 text-sm">
        {parts.map((p) => (
          <li key={p.key} data-part={p.key} className="flex flex-wrap items-center gap-x-3">
            <StatePill state={p.state} />
            <Link href={workHref(p.key)} className="hover:underline">
              <span className="mr-2 font-mono text-xs text-muted-foreground">{p.key}</span>
              {p.title}
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** Why a package can't be approved, where its button would be. */
function Unapprovable({ why }: { why: string }) {
  return (
    <p className="mt-3 text-xs text-failed" data-testid="unapprovable">
      {why}
    </p>
  );
}

/** The parts approving a package approves with it, to read first; with `shas`, each one's sha256 too. */
function PartsRead({ wp, shas }: { wp: WorkDetail; shas?: Record<string, string> }) {
  return proposedParts(wp).map((p) => (
    <section key={p.key} aria-label={`${p.key}, approved with it`} className="mt-3 rounded-md border bg-background text-foreground">
      <h3 className="border-b px-4 py-2 text-sm">
        <span className="mr-2 font-mono text-xs text-muted-foreground">{p.key}</span>
        {p.title}
        <span className="ml-2 text-xs text-muted-foreground">approved with it</span>
      </h3>
      <Drafted wp={p} />
      <div className="px-4 py-3 text-sm whitespace-pre-wrap">
        {p.body.trim() ? <Named text={p.body} repo={p.repo} /> : <span className="text-muted-foreground">No text.</span>}
      </div>
      {shas?.[p.key] ? (
        <p className="border-t px-4 py-2 text-xs text-muted-foreground">
          Its sha256: <code className="break-all">{shas[p.key]}</code>
        </p>
      ) : null}
    </section>
  ));
}

/** What the button that approves a package says it approves. */
function approveText(wp: WorkDetail): string {
  const parts = proposedParts(wp).length;
  if (parts === 0) return `Approve ${wp.key} as it reads`;
  return `Approve ${wp.key} and its ${parts === 1 ? "part" : `${parts} parts`} as they read`;
}

/** The prompt itself. */
function Body({ wp, className }: { wp: WorkPackage; className?: string }) {
  return (
    <div className={cn("px-4 py-3 text-sm whitespace-pre-wrap", className)} data-testid="body">
      {wp.body.trim() ? <Named text={wp.body} repo={wp.repo} /> : <span className="text-muted-foreground">No text: the title is all of it.</span>}
    </div>
  );
}

/** Says so when a model wrote the package, from issue text. */
function Drafted({ wp }: { wp: WorkPackage }) {
  if (!wp.drafted_with) return null;
  return (
    <Notice>
      <span data-testid="drafted">
        Drafted by <code>{wp.drafted_with}</code> from its issues: the words are a model's, written from issue text anyone could have
        put there. Read the body before approving it.
      </span>
    </Notice>
  );
}

/** What drive parked it with. */
function Question({ decision, repo }: { decision: WorkEvent; repo: string | null }) {
  return (
    <Notice>
      <span className="block text-xs text-muted-foreground">Drive asks ({when(decision.at)}):</span>
      <span className="whitespace-pre-wrap" data-testid="question">
        <Named text={decision.body} repo={repo} />
      </span>
    </Notice>
  );
}

/** "31 Jan 2027, 14:30" as the reader's clock and language have it. */
const moment = (at: Date) => at.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

/** "3 min ago", from an RFC 3339 time. */
function when(at: string): string {
  const s = Math.max(0, Math.round((Date.now() - Date.parse(at)) / 1000));
  if (Number.isNaN(s)) return "";
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

/** Runs `act` (a POST to the package), then says whether it went through; its error stays in view. */
function useAct(onChanged: (ok: boolean) => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ReactNode>("");
  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError("");
    let ok = true;
    try {
      await fn();
    } catch (err) {
      setError(problem(err));
      ok = false;
    }
    setBusy(false);
    onChanged(ok);
    return ok;
  };
  return { busy, error, act };
}

const path = (wp: Pick<WorkPackage, "key">, action: string) => `/work/${encodeURIComponent(wp.key)}/${action}`;

/** What approving `wp` sends: the sha256 of its body as shown, and of each part's that goes with it; null until they're known. */
function useApproval(wp: WorkDetail): { sha: string; parts: Record<string, string> } | null {
  const [known, setKnown] = useState<{ of: string; sha: string; parts: Record<string, string> } | null>(null);
  const parts = proposedParts(wp);
  const of = JSON.stringify([wp.body, ...parts.map((p) => [p.key, p.body])]);
  useEffect(() => {
    let live = true;
    Promise.all([sha256(wp.body), ...parts.map((p) => sha256(p.body))]).then(
      ([sha, ...shas]) => live && setKnown({ of, sha: sha!, parts: Object.fromEntries(parts.map((p, i) => [p.key, shas[i]!])) }),
      () => live && setKnown(null),
    );
    return () => {
      live = false;
    };
  }, [of]);
  return known?.of === of ? { sha: known.sha, parts: known.parts } : null;
}

function Approval({ wp, who, canApprove, onChanged }: { wp: WorkDetail; who: (id: string | null) => string; canApprove: boolean; onChanged: () => void }) {
  const approval = useApproval(wp);
  const sha = approval?.sha ?? "";
  const [asking, setAsking] = useState(false);
  const empty = unapprovable(wp);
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
      {canApprove ? <PartsRead wp={wp} /> : null}
      {canApprove && empty ? <Unapprovable why={empty} /> : null}
      {canApprove && !empty ? (
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <Button size="sm" variant="outline" onClick={() => setAsking(true)}>
            Approve…
          </Button>
          <span className="text-muted-foreground">It shows you the whole text and its sha256 first; drive runs what you read there.</span>
        </div>
      ) : null}
      {asking ? (
        <MoveDialog
          wp={wp}
          act="approve"
          onMoved={() => {
            setAsking(false);
            onChanged();
          }}
          onRefused={onChanged}
          onClose={() => setAsking(false)}
        />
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
      onKeyDown={postsOnCtrlEnter}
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

/** What a uz has to have to take it; the approval stands, as this changes who does it and not what. */
function PlanNeeds({ wp, onChanged }: { wp: WorkDetail; onChanged: () => void }) {
  const now = (wp.needs ?? []).join(", ");
  const [text, setText] = useState(now);
  const { busy, error, act } = useAct(onChanged);
  useEffect(() => setText(now), [now]);
  const needs = parseNeeds(text);
  const same = needs?.join(", ") === now;
  return (
    <form
      aria-label="Needs"
      className="text-xs"
      onKeyDown={postsOnCtrlEnter}
      onSubmit={(e) => {
        e.preventDefault();
        if (needs && !same) void act(() => post(path(wp, "plan"), { needs }));
      }}
    >
      <label className="block text-muted-foreground">
        Needs (only a uz that has them takes it)
        <span className="mt-1 flex gap-2">
          <Input value={text} onChange={(e) => setText(e.target.value)} placeholder="kube:core" title={NEEDS_HINT} aria-invalid={!needs} className="h-8 w-64 font-mono" />
          <Button type="submit" size="sm" variant="outline" disabled={busy || !needs || same}>
            Set
          </Button>
        </span>
      </label>
      {needs ? null : <p className="mt-1 text-failed">Each is kind:name, like {NEEDS_HINT}.</p>}
      {error ? <ErrorNote>{error}</ErrorNote> : null}
    </form>
  );
}

/** The time it waits for: drive leaves it alone until then. It stands in for no approval and no answer. */
function PlanWait({ wp, onChanged }: { wp: WorkDetail; onChanged: () => void }) {
  const [until, setUntil] = useState("");
  const [what, setWhat] = useState("");
  const { busy, error, act } = useAct(onChanged);
  // Under way or handed in, there's nothing left to hold.
  if (wp.state === "in_progress" || wp.state === "review") return null;
  if (heldOf(wp))
    return (
      <div className="text-xs">
        <Button size="sm" variant="outline" className="mt-5" disabled={busy} onClick={() => void act(() => post(path(wp, "plan"), { held_until: "" }))}>
          Stop waiting
        </Button>
        {error ? <ErrorNote>{error}</ErrorNote> : null}
      </div>
    );
  // As typed it's the reader's own time; the API gets the moment.
  const at = new Date(until);
  const ok = !Number.isNaN(at.getTime()) && what.trim() !== "";
  return (
    <form
      aria-label="Wait"
      className="text-xs"
      onKeyDown={postsOnCtrlEnter}
      onSubmit={(e) => {
        e.preventDefault();
        if (ok) void act(() => post(path(wp, "plan"), { held_until: at.toISOString(), held_for: what.trim() }));
      }}
    >
      <label className="block text-muted-foreground">
        Wait until (uz takes it up by itself after)
        <Input type="datetime-local" value={until} onChange={(e) => setUntil(e.target.value)} className="mt-1 h-8 w-64" />
      </label>
      <span className="mt-2 flex gap-2">
        <Input value={what} onChange={(e) => setWhat(e.target.value)} aria-label="What it waits for" placeholder="What it waits for" maxLength={200} className="h-8 w-64" />
        <Button type="submit" size="sm" variant="outline" disabled={busy || !ok}>
          Set
        </Button>
      </span>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
    </form>
  );
}

/** Two boxes for working time and tokens, `set` with what they say; `needed`: one of them at least. */
function BudgetForm({ label, hint, now, needed, busy, error, onSet }: { label: string; hint: string; now: Budget; needed: boolean; busy: boolean; error: ReactNode; onSet: (to: Budget) => void }) {
  const [time, setTime] = useState(typedTime(now.ms));
  const [count, setCount] = useState(typedTokens(now.tokens));
  useEffect(() => {
    setTime(typedTime(now.ms));
    setCount(typedTokens(now.tokens));
  }, [now.ms, now.tokens]);
  const ms = parseTime(time);
  const tokens = parseTokens(count);
  const to = ms === undefined || tokens === undefined || (needed && ms === null && tokens === null) ? null : { ms, tokens };
  const same = to?.ms === now.ms && to?.tokens === now.tokens;
  return (
    <form
      aria-label={label}
      className="text-xs"
      onKeyDown={postsOnCtrlEnter}
      onSubmit={(e) => {
        e.preventDefault();
        if (to && !same) onSet(to);
      }}
    >
      <p className="text-muted-foreground">{hint}</p>
      <div className="mt-1 flex gap-2">
        <Input aria-label="Working time" value={time} onChange={(e) => setTime(e.target.value)} placeholder="time: 2h" aria-invalid={ms === undefined} className="h-8 w-28 font-mono" />
        <Input aria-label="Tokens" value={count} onChange={(e) => setCount(e.target.value)} placeholder="tokens: 5M" aria-invalid={tokens === undefined} className="h-8 w-28 font-mono" />
        <Button type="submit" size="sm" variant="outline" disabled={busy || !to || same}>
          Set
        </Button>
      </div>
      {to ? null : <p className="mt-1 text-failed">Time like 2h or 1h30m, tokens like 5M or 500k{needed ? "; one of them at least" : ""}.</p>}
      {error ? <ErrorNote>{error}</ErrorNote> : null}
    </form>
  );
}

/** What it may use before drive parks it; the approval stands, as this changes for how long and not what. */
function PlanBudget({ wp, onChanged }: { wp: WorkDetail; onChanged: () => void }) {
  const { busy, error, act } = useAct(onChanged);
  return (
    <BudgetForm
      label="Budget"
      hint="Budget (parked once either is used up)"
      now={{ ms: wp.budget_ms ?? null, tokens: wp.budget_tokens ?? null }}
      needed
      busy={busy}
      error={error}
      onSet={(budget) => void act(() => post(path(wp, "plan"), { budget }))}
    />
  );
}

/** What all packages used today, and the limit for a day, if there's one. */
function Today({ day, canPlan, onChanged }: { day: WorkDay; canPlan: boolean; onChanged: () => void }) {
  const [open, setOpen] = useState(false);
  const { busy, error, act } = useAct((ok) => {
    if (ok) setOpen(false);
    onChanged();
  });
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return (
    <div className="mb-4 text-xs text-muted-foreground" data-testid="today">
      <span>Today: {dayText(day)}.</span>{" "}
      {day.paused ? (
        <span className="text-foreground">
          The day's limit of {amounts(day.limit_ms, day.limit_tokens, " or ")} is reached: new packages wait until {new Date(day.ends_at).toLocaleString()}.
        </span>
      ) : null}
      {canPlan && !open ? (
        <Button type="button" size="xs" variant="ghost" className="font-normal" onClick={() => setOpen(true)}>
          Daily limit…
        </Button>
      ) : null}
      {canPlan && open ? (
        <div className="mt-2">
          <BudgetForm
            label="Daily limit"
            hint={`What all packages may use in a day, from midnight in ${zone}. Past it drive takes no new one; leave a box empty for no limit.`}
            now={{ ms: day.limit_ms, tokens: day.limit_tokens }}
            needed={false}
            busy={busy}
            error={error}
            onSet={(limit) => void act(() => post("/work/limits", { ...limit, zone }))}
          />
        </div>
      ) : null}
    </div>
  );
}

function Drop({ wp, onChanged }: { wp: WorkDetail; onChanged: () => void }) {
  const [open, setOpen] = useState(false);
  if (!open)
    return (
      <Button size="sm" variant="outline" className="mt-5" onClick={() => setOpen(true)}>
        Drop…
      </Button>
    );
  return <DropForm wp={wp} onChanged={onChanged} onCancel={() => setOpen(false)} />;
}

type FormProps = { wp: Pick<WorkPackage, "key">; onChanged: (ok: boolean) => void; onCancel: () => void };

function DropForm({ wp, onChanged, onCancel }: FormProps) {
  const [reason, setReason] = useState("");
  const { busy, error, act } = useAct(onChanged);
  return (
    <form
      aria-label="Drop"
      className="min-w-[18rem] flex-1 text-xs"
      onKeyDown={postsOnCtrlEnter}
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
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>
          Keep it
        </Button>
      </div>
    </form>
  );
}

function Answer({ wp, decision, onChanged }: { wp: WorkDetail; decision: WorkEvent | null; onChanged: (ok: boolean) => void }) {
  const id = useId();
  const [text, setText] = useState("");
  const { busy, error, act } = useAct(onChanged);
  const answer = (a: string) => act(() => post(path(wp, "answer"), { answer: a }));
  const options = decision?.options ?? [];
  return (
    <section aria-label="Answer" className="mb-4 rounded-lg border bg-card px-4 py-3">
      <h2 className="mb-2 text-sm">Your answer</h2>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {options.length > 0 ? (
        <div className="mb-3 flex flex-wrap gap-2" role="group" aria-label="Options">
          {/* The button lies under its words, so what they name can be a link of its own. */}
          {options.map((o, i) => (
            <span key={o} className="relative inline-flex">
              <Button
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() => void answer(o)}
                aria-labelledby={`${id}-${i}`}
                className="absolute inset-0 size-full"
              />
              <span id={`${id}-${i}`} className="pointer-events-none relative px-3 py-1.5 text-sm font-medium [&_a]:pointer-events-auto">
                <Named text={o} repo={wp.repo} />
              </span>
            </span>
          ))}
        </div>
      ) : null}
      <form
        onKeyDown={postsOnCtrlEnter}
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
          <Button type="submit" size="sm" disabled={busy || !text.trim()} title="Ctrl+Enter">
            Answer
          </Button>
          <span className="text-xs text-muted-foreground">
            {wp.asked_ahead
              ? "Drive hasn't begun: your answer goes in the prompt, and the package back to be approved with it."
              : "It goes back to the backlog, your answer part of drive's input."}
          </span>
        </div>
      </form>
    </section>
  );
}

function Review({ wp, onChanged }: { wp: WorkDetail; onChanged: () => void }) {
  const [reopening, setReopening] = useState(false);
  const { busy, error, act } = useAct(onChanged);
  return (
    <section aria-label="Review" className="mb-4 rounded-lg border bg-card px-4 py-3">
      <h2 className="mb-2 text-sm">Your review</h2>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {reopening ? (
        <ReopenForm wp={wp} onChanged={onChanged} onCancel={() => setReopening(false)} />
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" disabled={busy} onClick={() => void act(() => post(path(wp, "accept")))}>
            Accept
          </Button>
          <Button size="sm" variant="outline" disabled={busy} onClick={() => setReopening(true)}>
            Reopen…
          </Button>
          <span className="text-xs text-muted-foreground">A pull request that's still open is merged when you accept. Look at that and the session below first.</span>
        </div>
      )}
    </section>
  );
}

function ReopenForm({ wp, onChanged, onCancel }: FormProps) {
  const [notes, setNotes] = useState("");
  const { busy, error, act } = useAct(onChanged);
  return (
    <form
      aria-label="Reopen"
      onKeyDown={postsOnCtrlEnter}
      onSubmit={(e) => {
        e.preventDefault();
        if (notes.trim()) void act(() => post(path(wp, "reopen"), { notes: notes.trim() }));
      }}
    >
      {error ? <ErrorNote>{error}</ErrorNote> : null}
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
        <Button type="submit" size="sm" disabled={busy || !notes.trim()} title="Ctrl+Enter">
          Reopen {wp.key}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

/** What it handed in to read, the latest first; the ones before stay as they were. */
function Documents({ wp }: { wp: WorkDetail }) {
  const documents = [...(wp.documents ?? [])].reverse();
  if (documents.length === 0) return null;
  return (
    <section aria-label="Documents" className="mb-4 rounded-lg border bg-card px-4 py-3">
      <h2 className="mb-1 text-sm">{documents.length > 1 ? "Documents" : "Document"}</h2>
      <ol className="space-y-1 text-sm">
        {documents.map((d) => (
          <li key={d.version} className="flex flex-wrap items-baseline gap-x-2">
            <Link href={documentHref(wp.key, d.version)} className="inline-flex items-baseline gap-1.5 text-primary-text [overflow-wrap:anywhere] hover:underline">
              <FileText className="size-3.5 shrink-0 self-center" />
              {d.title}
            </Link>
            <span className="text-xs text-muted-foreground" title={new Date(d.created_at).toLocaleString()}>
              {documents.length > 1 ? `${d.version} · ` : ""}
              {when(d.created_at)}
            </span>
          </li>
        ))}
      </ol>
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
            {e.to_state && e.to_state !== e.from_state ? (
              <StateDot state={e.to_state} className="absolute top-2 -left-[1.3rem] size-1.5 animate-none" />
            ) : (
              <span className="absolute top-2 -left-[1.3rem] size-1.5 rounded-full bg-border-strong" aria-hidden="true" />
            )}
            <p className="text-xs text-muted-foreground">
              <span className="text-foreground">{who(e.actor)}</span>
              {e.worker ? (
                <>
                  {" on "}
                  <span className="font-mono">{e.worker}</span>
                </>
              ) : null}{" "}
              {eventText(e)}
              <span title={new Date(e.at).toLocaleString()}> · {when(e.at)}</span>
            </p>
            <EventBody e={e} repo={wp.repo} />
          </li>
        ))}
      </ol>
    </section>
  );
}

/** A word on the package, in the log under your name and in drive's input; on a review it's what's left, so it reopens it. */
function Comment({ wp, reopens, onChanged }: { wp: WorkDetail; reopens: boolean; onChanged: () => void }) {
  const [text, setText] = useState("");
  const { busy, error, act } = useAct(onChanged);
  return (
    <form
      aria-label="Comment"
      className="mt-6"
      onKeyDown={postsOnCtrlEnter}
      onSubmit={(e) => {
        e.preventDefault();
        if (!busy && text.trim()) void act(() => post(path(wp, "comments"), { body: text.trim() })).then((ok) => ok && setText(""));
      }}
    >
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      <textarea
        aria-label="Your comment"
        value={text}
        onChange={(e) => setText(e.target.value)}
        rows={3}
        placeholder="Say something on this package"
        className={TEXTAREA}
      />
      <div className="mt-2 flex items-center gap-3">
        <Button type="submit" size="sm" disabled={busy || !text.trim()} title="Ctrl+Enter">
          Comment
        </Button>
        <span className="text-xs text-muted-foreground">
          {reopens
            ? "It reopens the package: drive takes it up again with what you say."
            : "Drive reads it the next time it takes this package."}
        </span>
      </div>
    </form>
  );
}

/** Lines past this are folded until asked for. */
const FOLD = 6;

function EventBody({ e, repo }: { e: WorkEvent; repo: string | null }) {
  const [all, setAll] = useState(false);
  if (e.kind === "transition" && e.from_state === "proposal" && e.to_state === "backlog")
    return e.body ? <p className="text-xs text-muted-foreground">body sha256 <code>{e.body.slice(0, 12)}</code></p> : null;
  // The first one's body is the package's own, shown above.
  if (e.kind === "transition" && !e.from_state) return null;
  const lines = e.body.split("\n");
  const long = lines.length > FOLD;
  return (
    <>
      {e.body ? (
        <p className="whitespace-pre-wrap">
          <Named text={long && !all ? lines.slice(0, FOLD).join("\n") + "\n…" : e.body} repo={repo} />
        </p>
      ) : null}
      {long ? (
        <button type="button" onClick={() => setAll(!all)} className="text-xs text-muted-foreground hover:underline">
          {all ? "Less" : "All of it"}
        </button>
      ) : null}
      {e.options && e.options.length > 0 ? (
        <ul className="mt-1 list-disc pl-5 text-xs text-muted-foreground">
          {e.options.map((o) => (
            <li key={o}>
              <Named text={o} repo={repo} />
            </li>
          ))}
        </ul>
      ) : null}
    </>
  );
}
