// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Work packages (ADR-0005): what uz drive works on, and who said so. The
// board has a column per state, each ordered by priority, the first to go
// first; a card dragged to another column, or sent there from its "Move to"
// menu, makes the move between them, asking first for what it needs said.
// A package's page (/work?wp=WP-N) has its body, its approval, its log with
// who made each move, and its links into the forge. What you can do shows
// only when you hold its permission: approve, drop, reorder, answer a parked
// decision, accept or reopen a review, propose. The API decides all of it
// and names you in the log; this only shows it.

import { useEffect, useId, useMemo, useRef, useState, type DragEvent, type FormEvent, type ReactNode } from "react";
import { ArrowDown, ArrowLeft, ArrowUp, ChevronDown, ExternalLink, Plus, X } from "lucide-react";
import { DropdownMenu } from "radix-ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Pill } from "@/components/console";
import { ErrorNote, Notice, problem, Section } from "@/components/layout";
import { get, post, useMe } from "@/lib/api";
import { Link, navigate, useLocation } from "@/lib/router";
import { cn } from "@/lib/utils";
import { Sessions } from "@/pages/work-stats";
import {
  columns,
  droppedAt,
  eventText,
  FORGE,
  isRepo,
  lastOf,
  linkHref,
  linkLabel,
  linkText,
  moves,
  movesTo,
  NEEDS_HINT,
  packageKey,
  parseNeeds,
  personName,
  REORDERED,
  reorder,
  sha256,
  STATE_LOOK,
  STATE_TEXT,
  textPieces,
  workerOf,
  workHref,
  WORK_STATES,
  type MoveAct,
  type WorkBoard,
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
      <div className={cn("wrap", key ? "max-w-[1400px]" : "max-w-[1800px]")}>{key ? <PackagePage key={key} pkey={key} permissions={me.permissions} /> : <Board permissions={me.permissions} />}</div>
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

function Board({ permissions }: { permissions?: string[] }) {
  const [packages, setPackages] = useState<WorkPackage[] | null>(null);
  const [waits, setWaits] = useState<Record<string, string[]>>({});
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
        setWaits(l.waits_for ?? {});
        setError("");
      })
      .catch((err: Error) => latest() && setError(problem(err)));
  }, [tick]);

  // A package being moved shows where it's going, until the API says no.
  const cols = useMemo(
    () => columns((packages ?? []).map((p) => (moving && !moving.refused && p.key === moving.wp.key ? { ...p, state: moving.to } : p))),
    [packages, moving],
  );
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

  const order = async (state: WorkState, from: number, to: number) => {
    const p = cols[state][from];
    const changes = reorder(cols[state], from, to);
    if (!p || changes.length === 0) return;
    setRefusal("");
    const priorities = new Map(changes.map((c) => [c.key, c.priority]));
    settle((q) => ({ ...q, priority: priorities.get(q.key) ?? q.priority }));
    try {
      for (const change of changes) {
        await post(path(change, "plan"), { priority: change.priority });
      }
    } catch (err) {
      const was = new Map(cols[state].map((q) => [q.key, q.priority]));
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
    const act = movesTo(wp.state, permissions)[to];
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

  const goes = dragged ? movesTo(dragged.state, permissions) : {};

  return (
    <>
      <div className="mb-6 flex flex-wrap items-baseline justify-between gap-3">
        <h1 className="text-xl">Work packages</h1>
        <p className="max-w-[70ch] text-xs text-muted-foreground">
          What drive works on: approved into the backlog, taken by priority, parked when it needs an answer, handed in for review. Each running
          uz takes one package at a time, and a card says which one is on it. Drag a card to move it, or use its menu; every move names who made it. This page looks again every ten seconds.
        </p>
      </div>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {refusal ? <Refusal>{refusal}</Refusal> : null}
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

/** Which uz is on a package, or handed it in, in a sentence. */
const onIt = (p: WorkPackage) => (p.state === "in_progress" ? `The uz called ${workerOf(p)} is on it` : `The uz called ${workerOf(p)} handed it in`);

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
  const goes = movesTo(wp.state, permissions);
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
              {STATE_TEXT[to].label}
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

/** The body, its sha256, and the button that approves that body and no other. */
function ApproveForm({ wp, onChanged, onCancel }: { wp: WorkDetail; onChanged: (ok: boolean) => void; onCancel: () => void }) {
  const sha = useSha(wp.body);
  const { busy, error, act } = useAct(onChanged);
  return (
    <>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      <Drafted wp={wp} />
      <Body wp={wp} className="max-h-[50dvh] overflow-y-auto rounded-md border bg-background" />
      <p className="mt-3 text-xs text-muted-foreground">
        Approving pins this body under your name; drive runs what you read here. Its sha256:{" "}
        <code className="break-all" data-testid="sha">
          {sha}
        </code>
      </p>
      <div className="mt-3 flex gap-2">
        <Button size="sm" disabled={busy || !sha} onClick={() => void act(() => post(path(wp, "approve"), { sha }))}>
          Approve {wp.key} as it reads
        </Button>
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
        <h2 className="flex items-baseline justify-between gap-2 text-sm">
          {STATE_TEXT[state].label}
          <span className="text-xs text-muted-foreground">{packages.length}</span>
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
            {workerOf(p) ? (
              <p className="mt-1 truncate text-xs text-muted-foreground" data-testid="worker" title={onIt(p)}>
                {p.state === "in_progress" ? "on it: " : "by "}
                <span className="font-mono text-foreground">{workerOf(p)}</span>
              </p>
            ) : null}
            <Needs needs={p.needs} waits={waits[p.key]} className="mt-1 block text-xs text-muted-foreground [overflow-wrap:anywhere]" />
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

function ProposeForm({ repos, onCancel }: { repos: string[]; onCancel: () => void }) {
  const [title, setTitle] = useState("");
  const [repo, setRepo] = useState("");
  const [body, setBody] = useState("");
  // The prompt is all it needs; the rest shows when asked for.
  const [more, setMore] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ReactNode>("");
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!title.trim() && !body.trim()) return setError("Say what drive is to do: the prompt is all a package needs.");
    if (repo.trim() && !isRepo(repo)) return setError("The repository is owner/name on the forge, e.g. uzcode/uzcode.");
    setBusy(true);
    setError("");
    try {
      const made = await post<WorkPackage>("/work", { title: title.trim() || null, repo: repo.trim() || null, body });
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
        The prompt: what drive is to do, and what done means
        <textarea value={body} onChange={(e) => setBody(e.target.value)} rows={8} className={cn(TEXTAREA, "mt-1")} />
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
        </>
      ) : (
        <Button type="button" size="xs" variant="ghost" className="gap-1 font-normal text-muted-foreground" onClick={() => setMore(true)}>
          <ChevronDown />
          Title and repository (optional)
        </Button>
      )}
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
          {workerOf(wp) ? (
            <span data-testid="worker" title={onIt(wp)}>
              {wp.state === "in_progress" ? "on it: " : "by "}
              <span className="font-mono text-foreground">{workerOf(wp)}</span>
            </span>
          ) : null}
          {wp.repo ? (
            <a href={`${FORGE}/${wp.repo}`} className="font-mono hover:underline">
              {wp.repo}
            </a>
          ) : null}
          <span>priority {wp.priority}</span>
          <Needs needs={wp.needs} waits={wp.waits_for} />
          <span title={new Date(wp.created_at).toLocaleString()}>
            proposed by {who(wp.created_by)} {when(wp.created_at)}
          </span>
        </div>
      </header>

      <Drafted wp={wp} />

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
          {may.drop ? <Drop wp={wp} onChanged={onChanged} /> : null}
        </div>
      ) : null}

      <Sessions sessions={wp.sessions ?? []} />
      <Links wp={wp} />
      <Log wp={wp} who={who} />
      {may.comment ? <Comment wp={wp} reopens={may.accept} onChanged={onChanged} /> : null}
    </article>
  );
}

/** The prompt itself. */
function Body({ wp, className }: { wp: WorkPackage; className?: string }) {
  return (
    <div className={cn("px-4 py-3 text-sm whitespace-pre-wrap", className)} data-testid="body">
      {wp.body ? <Named text={wp.body} repo={wp.repo} /> : <span className="text-muted-foreground">No body: the title is all of it.</span>}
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

/** The sha256 of `body`, "" until it's known. */
function useSha(body: string): string {
  const [sha, setSha] = useState({ of: "", is: "" });
  useEffect(() => {
    let live = true;
    sha256(body).then((is) => live && setSha({ of: body, is }), () => live && setSha({ of: body, is: "" }));
    return () => {
      live = false;
    };
  }, [body]);
  return sha.of === body ? sha.is : "";
}

function Approval({ wp, who, canApprove, onChanged }: { wp: WorkDetail; who: (id: string | null) => string; canApprove: boolean; onChanged: () => void }) {
  const sha = useSha(wp.body);
  const [sure, setSure] = useState(false);
  const { busy, error, act } = useAct(onChanged);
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
          <span className="text-xs text-muted-foreground">Look at its commits and session below first.</span>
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
        <Button type="submit" size="sm" disabled={busy || !notes.trim()}>
          Reopen {wp.key}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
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
        onKeyDown={(e) => {
          if (e.key !== "Enter" || !(e.ctrlKey || e.metaKey) || e.repeat) return;
          e.preventDefault();
          e.currentTarget.form?.requestSubmit();
        }}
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
