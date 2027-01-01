// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Your workspaces (`uz ws`) and your shells in them, in one place, under the
// site's top bar (with the site's menu behind its burger): a bar on the left
// to switch between shells, open another in any workspace or close one, and
// the terminal in front filling the rest.
// Each shell is a restty
// (https://github.com/wiedymi/restty), libghostty-vt in WebAssembly drawn
// with WebGPU or WebGL2, as `uz agent serve` has it, kept running while
// another is in front, and split into panes (right-click, or Ctrl+Shift+O
// and Ctrl+Shift+E; Cmd+D and Cmd+Shift+D on a Mac), each pane a shell of
// its own. The API hands out a ticket for each shell and relays
// it to the uzcode daemon on the workspace's cluster (lib/api's relay.rs).
// The address names the open shells, so a reload opens them again.

import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Boxes, Maximize2, Minimize2, PanelLeft, Pencil, Play, Plus, RotateCcw, Square, SquareTerminal, Trash2, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dot, type State } from "@/components/console";
import { problem, TopBar } from "@/components/layout";
import { apiUrl, del, get, isMember, post, useMe } from "@/lib/api";
import { UPGRADE } from "@/lib/membership";
import { hostsPath, kubeState, providerLabel, type HostList } from "@/lib/hosts";
import { touch, type PasskeyChallenge } from "@/lib/passkeys";
import { navigate, useLocation, useTitle } from "@/lib/router";
import {
  ADMIN,
  closePath,
  defaultUser,
  endedWith,
  isAdmin,
  noAdminShell,
  freeName,
  makePath,
  noClose,
  noMake,
  noShell,
  powerPath,
  validName,
  validUser,
  SHELL_NAME_MAX,
  shellName,
  shellsHref,
  shellsIn,
  shellSocketUrl,
  paneAfter,
  paneKey,
  paneKeyLabel,
  tabLife,
  ticketPath,
  type PaneAction,
  type ShellLife,
  type Bastion,
  type ShellRef,
  type Workspace,
  type WorkspaceCluster,
  type WorkspaceList,
} from "@/lib/workspaces";
import regular from "@/fonts/CaskaydiaMonoNF-Regular.woff2?url";
import bold from "@/fonts/CaskaydiaMonoNF-Bold.woff2?url";
import semiBold from "@/fonts/CaskaydiaMonoNF-SemiBold.woff2?url";
import icons from "@/fonts/CaskaydiaMonoNF-icons.woff2?url";

type Restty = import("restty").Restty;

// Cascadia Mono Nerd Font, the console's own: the letters, then the icons.
const FONTS = [
  { url: regular, name: "CaskaydiaMono NF Regular", weight: 400 },
  { url: bold, name: "CaskaydiaMono NF Bold", weight: 700 },
  { url: semiBold, name: "CaskaydiaMono NF SemiBold", weight: 600 },
  { url: icons, name: "CaskaydiaMono NF Icons", weight: 400 },
];

// The Keyboard Lock API (Chrome, Edge, Opera), not in TypeScript's DOM types.
type KeyboardLock = { lock(keys?: string[]): Promise<void>; unlock(): void };
const keyboard = () => (navigator as Navigator & { keyboard?: KeyboardLock }).keyboard;

/**
 * Brave's Shields take `navigator.keyboard` away, against fingerprinting
 * (brave/brave-browser#50719), so there is nothing to lock with until
 * fingerprinting protection is off for the site.
 */
const shieldsHideLock = () =>
  !keyboard() && Boolean((navigator as Navigator & { brave?: unknown }).brave);

/** Why full screen won't give the shell Esc and Ctrl+W here, if it won't. */
type LockTrouble = "shields" | "unsupported" | "blocked";

const TIPS: Record<LockTrouble, string> = {
  shields:
    "Brave's Shields keep Esc and Ctrl+W from the shell, even in full screen. To let them through, click the lion in the address bar, turn off fingerprint blocking for this site, and reload.",
  unsupported:
    "This browser keeps Esc and Ctrl+W from the shell, even in full screen (Chrome and Edge let them through). Ctrl+[ is Esc for the shell.",
  blocked:
    "Keyboard lock is blocked for this site, so Esc and Ctrl+W stay with the browser in full screen. Allow it in the site's settings (the icon left of the address) and reload.",
};

/** Looks for what would keep the keyboard lock from working; null if nothing. */
async function lockTrouble(): Promise<LockTrouble | null> {
  if (shieldsHideLock()) return "shields";
  if (!keyboard()) return "unsupported";
  try {
    const { state } = await navigator.permissions.query({ name: "keyboard-lock" as PermissionName });
    if (state === "denied") return "blocked";
  } catch {
    // No such permission here: nothing in the way.
  }
  return null;
}

const TIP_DISMISSED = "shell.lock-tip.dismissed";

/** The tip for what's in the way, once a look found it; until dismissed. */
function useLockTip() {
  const [tip, setTip] = useState<LockTrouble | null>(null);
  useEffect(() => {
    void lockTrouble().then((t) => {
      if (t && localStorage.getItem(TIP_DISMISSED) !== t) setTip(t);
    });
  }, []);
  const dismiss = useCallback(() => {
    if (tip) localStorage.setItem(TIP_DISMISSED, tip);
    setTip(null);
  }, [tip]);
  return { tip: tip && TIPS[tip], dismiss };
}

/** What the bar says in full screen. */
const fullNote = (locked: boolean) =>
  locked
    ? "Every key goes to the shell; hold Esc to leave"
    : shieldsHideLock()
      ? "Brave's Shields keep Esc: turn off fingerprint blocking for this site, then full screen again. Till then Ctrl+[ is Esc"
      : "This browser keeps Esc to leave full screen; Ctrl+[ is Esc for the shell";

/** Locks the keyboard; whether it took. */
const lockKeys = (kb: KeyboardLock | undefined) =>
  kb ? kb.lock().then(() => true, () => false) : Promise.resolve(false);

/**
 * Whether the page is full screen, whether the keyboard is locked, and the
 * way in and out. Browsers keep Ctrl+W, Ctrl+T, Ctrl+N and such to
 * themselves, so a shell never sees them; the one way a page gets them is
 * full screen with the keyboard locked. Then they all go to the shell, Esc
 * too (vim's), and only holding Esc leaves. Where the lock doesn't take
 * (Firefox, Safari), Esc leaves full screen, and Ctrl+[ is Esc for the shell.
 */
function useFullscreen(onChange: () => void) {
  const [full, setFull] = useState(false);
  const [locked, setLocked] = useState(false);
  useEffect(() => {
    const changed = () => {
      const now = Boolean(document.fullscreenElement);
      setFull(now);
      if (!now) {
        keyboard()?.unlock();
        setLocked(false);
      }
      onChange();
    };
    document.addEventListener("fullscreenchange", changed);
    return () => document.removeEventListener("fullscreenchange", changed);
  }, [onChange]);
  const toggle = useCallback(async () => {
    if (document.fullscreenElement) {
      await document.exitFullscreen().catch(() => {});
      return;
    }
    const kb = keyboard();
    // Lock first, in the same click as the full screen request: the lock
    // waits for full screen, and that is what has Chrome hand Esc over
    // rather than leave on it. keyboardLock is the same ask in the
    // browsers that take it as a full screen option.
    const early = lockKeys(kb);
    const options = { navigationUI: "hide", keyboardLock: "browser" } as FullscreenOptions;
    await document.documentElement.requestFullscreen(options).catch(() => {});
    if (!document.fullscreenElement) {
      kb?.unlock();
      return;
    }
    const ok = (await early) || (await lockKeys(kb));
    setLocked(ok && Boolean(document.fullscreenElement));
  }, []);
  // F11 goes into our full screen, the one with the keyboard locked, rather
  // than the browser's, which locks nothing. Only into it: in full screen
  // every key is the shell's, F11 too, and holding Esc is the one way out.
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key !== "F11" || e.ctrlKey || e.altKey || e.metaKey || e.shiftKey) return;
      if (document.fullscreenElement) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      void toggle();
    };
    window.addEventListener("keydown", key, { capture: true });
    return () => window.removeEventListener("keydown", key, { capture: true });
  }, [toggle]);
  return { full, locked, toggle };
}

/** Your workspaces and clusters, looked up again each time `tick` changes. */
function useWorkspaces(enabled: boolean, tick: number) {
  const [list, setList] = useState<Workspace[] | null>(null);
  const [clusters, setClusters] = useState<WorkspaceCluster[]>([]);
  const [bastions, setBastions] = useState<Bastion[]>([]);
  const [error, setError] = useState<ReactNode>("");
  /** Counts the answers, a failed one too, for whoever looks again after each. */
  const [answers, setAnswers] = useState(0);
  useEffect(() => {
    if (!enabled) return;
    const ctl = new AbortController();
    get<WorkspaceList>("/workspaces", ctl.signal)
      .then((l) => {
        setList(l.workspaces);
        setClusters(l.clusters ?? []);
        setBastions(l.bastions ?? []);
        setError("");
      })
      .catch((err: Error) => {
        if (!ctl.signal.aborted) setError(problem(err));
      })
      .finally(() => {
        if (!ctl.signal.aborted) setAnswers((n) => n + 1);
      });
    return () => ctl.abort();
  }, [enabled, tick]);
  return { list, clusters, bastions, error, answers };
}

/** What a shell is in, as the page says it: its workspace, or "admin" for an admin shell on its host. */
const inName = (s: Pick<ShellRef, "ws">) => (isAdmin(s) ? "admin" : s.ws);

/** How often the list is looked at again while a workspace is starting. */
const STARTING_EVERY_MS = 4000;

/** One open shell; `id` tells two in the same workspace apart. */
type Tab = ShellRef & { id: number };

/** Where a tab's shells are, all its panes taken together. */
type Life = ShellLife;

const DOT: Record<Life["phase"], State> = { opening: "reconciling", open: "settled", over: "failed" };
const dotOf = (life: Life | undefined): State =>
  !life ? "reconciling" : life.phase === "over" && life.clean ? "desired" : DOT[life.phase];

const NAV_HIDDEN = "shell.nav.hidden";

let nextId = 1;

export function Workspaces() {
  const { me } = useMe();
  const { query } = useLocation();
  const first = useMemo(() => shellsIn(query), []); // eslint-disable-line react-hooks/exhaustive-deps

  const [tabs, setTabs] = useState<Tab[]>(() => first.shells.map((s) => ({ ...s, id: nextId++ })));
  const [active, setActive] = useState<number | null>(() => tabs[first.at]?.id ?? null);
  const [lives, setLives] = useState<Record<number, Life>>({});
  const [focusTick, setFocusTick] = useState(0);
  const [picking, setPicking] = useState(false);
  const [listTick, setListTick] = useState(0);
  const [navHidden, setNavHidden] = useState(() => typeof localStorage !== "undefined" && localStorage.getItem(NAV_HIDDEN) === "1");

  const front = tabs.find((t) => t.id === active) ?? null;
  useTitle(front ? `${inName(front)} · uzcode.ai` : "Your workspaces · uzcode.ai");

  // Without a membership the page is locked: to the account, to upgrade.
  const member = isMember(me);
  useEffect(() => {
    const here = `${location.pathname}${query.size ? `?${query}` : ""}`;
    if (me && !me.user) navigate(`/login?next=${encodeURIComponent(here)}`, { replace: true });
    else if (me && !member) navigate(UPGRADE, { replace: true });
  }, [me, member, query]);

  const { list, clusters, bastions, error, answers } = useWorkspaces(member, listTick);
  const hostName = useCallback(
    (host: string) => list?.find((w) => w.host_id === host)?.host_name ?? bastions.find((b) => b.host_id === host)?.host_name ?? "",
    [list, bastions],
  );
  const relist = useCallback(() => setListTick((n) => n + 1), []);
  // One starting is looked at again until it runs, so a shell is a click away once it does.
  const starting = list?.some((w) => w.state === "starting") ?? false;
  useEffect(() => {
    if (!starting) return;
    const t = setTimeout(relist, STARTING_EVERY_MS);
    return () => clearTimeout(t);
  }, [starting, answers, relist]);

  // The address names the open shells and the one in front.
  useEffect(() => {
    if (!member) return;
    const at = Math.max(0, tabs.findIndex((t) => t.id === active));
    history.replaceState(null, "", shellsHref(tabs, at));
  }, [me, tabs, active]);

  const refocus = useCallback(() => setFocusTick((n) => n + 1), []);
  const { full, locked, toggle } = useFullscreen(refocus);
  const { tip, dismiss } = useLockTip();

  // A new shell takes its workspace's name ("dev", "dev 2"); rename it in the bar.
  const add = useCallback((host: string, ws: string) => {
    const id = nextId++;
    setTabs((ts) => [...ts, { host, ws, id }]);
    setActive(id);
    setPicking(false);
  }, []);

  // The shell being renamed, if one is.
  const [editing, setEditing] = useState<number | null>(null);
  const rename = useCallback(
    (id: number, typed: string | null) => {
      setEditing(null);
      if (typed !== null) {
        const name = shellName(typed);
        setTabs((ts) => ts.map((t) => (t.id === id ? (({ name: _, ...rest }) => (name ? { ...rest, name } : rest))(t) : t)));
      }
      refocus();
    },
    [refocus],
  );

  const close = useCallback((id: number) => {
    setTabs((ts) => ts.filter((t) => t.id !== id));
    setLives(({ [id]: _, ...others }) => others);
    setFocusTick((n) => n + 1);
  }, []);

  // The one in front closed: the one below comes to the front, else the one above.
  const frontAt = useRef(0);
  const at = tabs.findIndex((t) => t.id === active);
  if (at >= 0) frontAt.current = at;
  useEffect(() => {
    if (at < 0 && tabs.length > 0) setActive(tabs[Math.min(frontAt.current, tabs.length - 1)]!.id);
    if (tabs.length === 0 && active !== null) setActive(null);
  }, [at, tabs, active]);

  // A workspace closed: its shells went with it, and the list is looked up again.
  const closed = useCallback((w: Workspace) => {
    setTabs((ts) => ts.filter((t) => t.host !== w.host_id || t.ws !== w.name));
    setListTick((n) => n + 1);
  }, []);

  const show = useCallback((id: number) => {
    setActive(id);
    setFocusTick((n) => n + 1);
  }, []);

  const setLife = useCallback((id: number, life: Life) => setLives((ls) => ({ ...ls, [id]: life })), []);

  // Out of full screen, Ctrl+W meant for a shell would close the tab: while
  // one is open, the browser asks first.
  const anyOpen = useRef(false);
  anyOpen.current = Object.values(lives).some((l) => l.phase === "open");
  useEffect(() => {
    const guard = (e: BeforeUnloadEvent) => {
      if (!anyOpen.current) return;
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", guard);
    return () => window.removeEventListener("beforeunload", guard);
  }, []);

  const toggleNav = () => {
    setNavHidden((h) => {
      localStorage.setItem(NAV_HIDDEN, h ? "0" : "1");
      return !h;
    });
    refocus();
  };

  const pick = (open: boolean) => {
    setPicking(open);
    if (open) setListTick((n) => n + 1);
    else refocus();
  };

  if (!member || !me?.user) return null;

  // The name you gave a shell, else its workspace's: two shells in the same
  // workspace, the second is "dev 2".
  const defaults = new Map<number, string>();
  const labels = new Map<number, string>();
  const seen = new Map<string, number>();
  for (const t of tabs) {
    const key = `${t.host}/${t.ws}`;
    const n = (seen.get(key) ?? 0) + 1;
    seen.set(key, n);
    const plain = n > 1 ? `${inName(t)} ${n}` : inName(t);
    defaults.set(t.id, plain);
    labels.set(t.id, t.name ?? plain);
  }
  // What a new shell in `ws` is called when you don't name it.
  const nextDefault = (host: string, ws: string) => {
    const n = (seen.get(`${host}/${ws}`) ?? 0) + 1;
    const plain = inName({ ws });
    return n > 1 ? `${plain} ${n}` : plain;
  };
  // No workspace, and nothing to open a shell in or nowhere to make one:
  // the page says how to get a cluster, or which host is on its way to
  // being one, and looks again until it's there. A bastion that's up
  // before its cluster is (its admin shell in the bar) doesn't hide that.
  const nothing = list?.length === 0 && (bastions.length === 0 || clusters.length === 0);

  return (
    <div className="flex h-full flex-col bg-[#282828] text-[#d5c4a1]">
      <TopBar
        tone="shell"
        onMenuClose={refocus}
        after={
          <>
            {full ? (
              <span className="truncate" role="status">
                {fullNote(locked)}
              </span>
            ) : null}
            <button
              type="button"
              onClick={() => void toggle()}
              title={
                full
                  ? locked
                    ? "Leave full screen (or hold Esc)"
                    : "Leave full screen (or press Esc)"
                  : "Full screen (F11): Esc, Ctrl+W and the browser's other keys go to the shell"
              }
              className="flex shrink-0 items-center gap-1.5 hover:text-bar-fg"
            >
              {full ? <Minimize2 className="size-3.5" /> : <Maximize2 className="size-3.5" />}
              {full ? "Exit full screen" : "Full screen"}
              {full ? null : <kbd className="font-mono text-[10px] opacity-60">F11</kbd>}
            </button>
          </>
        }
      >
        <button
          type="button"
          onClick={toggleNav}
          title={navHidden ? "Show your shells" : "Hide the bar"}
          aria-label={navHidden ? "Show your shells" : "Hide the bar"}
          className="shrink-0 hover:text-bar-fg"
        >
          <PanelLeft className="size-3.5" />
        </button>
        {front && editing === front.id && navHidden ? (
          <NameInput value={front.name ?? ""} placeholder={defaults.get(front.id) ?? inName(front)} onDone={(n) => rename(front.id, n)} />
        ) : front ? (
          <button
            type="button"
            onDoubleClick={() => setEditing(front.id)}
            title="Double-click to rename this shell"
            className="truncate font-mono text-bar-fg"
          >
            {labels.get(front.id)}
          </button>
        ) : (
          <span className="truncate font-mono text-bar-fg">Shells</span>
        )}
        {front && (front.name || hostName(front.host)) ? (
          <span className="truncate">
            {front.name ? inName(front) : null}
            {front.name && hostName(front.host) ? " " : null}
            {hostName(front.host) ? `on ${hostName(front.host)}` : null}
          </span>
        ) : null}
      </TopBar>

      <div className="flex min-h-0 flex-1">
        {navHidden ? null : (
          <nav aria-label="Your shells" className="relative flex w-56 shrink-0 flex-col border-r border-white/10 bg-[#1d2021] text-xs">
            <div className="flex h-8 shrink-0 items-center justify-between px-3 text-[#a89984]">
              <span>Shells</span>
              <button
                type="button"
                onClick={() => pick(!picking)}
                // Not a click away from the picker: this button toggles it.
                onMouseDown={(e) => e.stopPropagation()}
                title="Open a shell in one of your workspaces, or an admin shell on a bastion"
                aria-label="New shell"
                aria-expanded={picking}
                className="hover:text-[#ebdbb2]"
              >
                <Plus className="size-4" />
              </button>
            </div>
            <ul className="min-h-0 flex-1 overflow-y-auto pb-2">
              {tabs.map((t) => (
                <li key={t.id}>
                  <div
                    className={`group mx-1.5 flex items-center gap-2 rounded px-2 py-1.5 ${
                      t.id === active ? "bg-white/10 text-[#ebdbb2]" : "text-[#d5c4a1] hover:bg-white/5"
                    }`}
                  >
                    {editing === t.id ? (
                      <div className="flex min-w-0 flex-1 items-center gap-2">
                        <Dot state={dotOf(lives[t.id])} />
                        <NameInput value={t.name ?? ""} placeholder={defaults.get(t.id) ?? inName(t)} onDone={(n) => rename(t.id, n)} />
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => show(t.id)}
                        onDoubleClick={() => setEditing(t.id)}
                        aria-current={t.id === active ? "page" : undefined}
                        className="flex min-w-0 flex-1 items-center gap-2 text-left"
                        title={lives[t.id]?.phase === "over" ? (lives[t.id] as { why: string }).why : "Double-click to rename"}
                      >
                        <Dot state={dotOf(lives[t.id])} />
                        <span className="min-w-0">
                          <span className="block truncate font-mono">{labels.get(t.id)}</span>
                          {t.name || hostName(t.host) ? (
                            <span className="block truncate text-[11px] text-[#928374]">
                              {[t.name ? inName(t) : "", hostName(t.host)].filter(Boolean).join(" on ")}
                            </span>
                          ) : null}
                        </span>
                      </button>
                    )}
                    {editing === t.id ? null : (
                      <button
                        type="button"
                        onClick={() => setEditing(t.id)}
                        title="Rename this shell"
                        aria-label={`Rename ${labels.get(t.id)}`}
                        className="invisible shrink-0 text-[#a89984] group-hover:visible hover:text-[#ebdbb2] focus-visible:visible"
                      >
                        <Pencil className="size-3" />
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => close(t.id)}
                      title="Close this shell"
                      aria-label={`Close ${labels.get(t.id)}`}
                      className="invisible shrink-0 text-[#a89984] group-hover:visible hover:text-[#ebdbb2] focus-visible:visible"
                    >
                      <X className="size-3.5" />
                    </button>
                  </div>
                </li>
              ))}
            </ul>
            {picking ? (
              <div className="absolute top-8 right-1.5 left-1.5 z-20 max-h-[70%] overflow-y-auto rounded-md border border-white/10 bg-[#282828] p-1 shadow-lg">
                <Picker
                  list={list}
                  clusters={clusters}
                  bastions={bastions}
                  user={defaultUser(me.user)}
                  error={error}
                  nameFor={(w) => nextDefault(w.host_id, w.name)}
                  onPick={(w) => add(w.host_id, w.name)}
                  onPickAdmin={(b) => add(b.host_id, ADMIN)}
                  onClosed={closed}
                  onChanged={relist}
                  onClose={() => pick(false)}
                />
              </div>
            ) : null}
          </nav>
        )}

        <main className="relative min-w-0 flex-1 overflow-hidden">
          {tabs.map((t) => (
            <Pane
              key={t.id}
              tab={t}
              label={labels.get(t.id) ?? inName(t)}
              active={t.id === active}
              focusTick={focusTick}
              onLife={setLife}
            />
          ))}
          {tabs.length === 0 && nothing ? <Empty clusters={clusters} user={defaultUser(me.user)} onMade={relist} onChanged={relist} /> : null}
          {tabs.length === 0 && list !== null && !nothing ? (
            <div className="mx-auto max-w-md p-6 text-sm">
              <h1 className="mb-1 text-base text-[#ebdbb2]">Your workspaces</h1>
              <p className="mb-4 text-[#a89984]">Pick one for a shell in it, logged in as you. The + in the bar opens more, in any of them.</p>
              <div className="rounded-md border border-white/10 p-1">
                <Picker
                  list={list}
                  clusters={clusters}
                  bastions={bastions}
                  user={defaultUser(me.user)}
                  error={error}
                  nameFor={(w) => nextDefault(w.host_id, w.name)}
                  onPick={(w) => add(w.host_id, w.name)}
                  onPickAdmin={(b) => add(b.host_id, ADMIN)}
                  onClosed={closed}
                  onChanged={relist}
                />
              </div>
            </div>
          ) : null}
          {tip ? (
            <div className="absolute top-3 right-3 z-10 flex max-w-[min(90%,60ch)] items-start gap-3 rounded-md border border-[#dc9723]/40 bg-[#1d2021]/95 px-3 py-2 text-sm text-[#d5c4a1] shadow">
              <span role="note">
                <span className="text-[#dc9723]">Tip: </span>
                {tip}
              </span>
              <button
                type="button"
                onClick={() => {
                  dismiss();
                  refocus();
                }}
                aria-label="Dismiss the tip"
                className="shrink-0 text-[#a89984] hover:text-[#ebdbb2]"
              >
                <X className="size-4" />
              </button>
            </div>
          ) : null}
        </main>
      </div>
    </div>
  );
}

/**
 * Your workspaces to open a shell in; the ones without a shell to be had say
 * why. Each can be stopped, started and closed (once you say so) from here,
 * and a new one made. Your bastions come first, for an admin shell.
 */
function Picker({
  list,
  clusters,
  bastions,
  user,
  error,
  nameFor,
  onPick,
  onPickAdmin,
  onClosed,
  onChanged,
  onClose,
}: {
  list: Workspace[] | null;
  clusters: WorkspaceCluster[];
  /** The hosts that take an admin shell. */
  bastions: Bastion[];
  /** Who you'd be in a new one. */
  user: string;
  error: ReactNode;
  /** What a shell in `w` is called unless you name it. */
  nameFor: (w: Workspace) => string;
  onPick: (w: Workspace) => void;
  /** An admin shell on `b`. */
  onPickAdmin: (b: Bastion) => void;
  /** `w` was closed. */
  onClosed: (w: Workspace) => void;
  /** One was made, stopped or started: the list is looked up again. */
  onChanged: () => void;
  onClose?: () => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  // The workspace you're asked about closing, if one.
  const [asking, setAsking] = useState<string | null>(null);
  // The workspace being stopped or started, and what went wrong last.
  const [powering, setPowering] = useState<string | null>(null);
  const [powerError, setPowerError] = useState<{ key: string; message: string } | null>(null);
  const [making, setMaking] = useState(false);
  const power = async (w: Workspace, key: string, act: "stop" | "start") => {
    setPowering(key);
    setPowerError(null);
    try {
      await post(powerPath(w.host_id, w.name, act));
      onChanged();
    } catch (err) {
      setPowerError({ key, message: (err as Error).message });
    } finally {
      setPowering(null);
    }
  };
  useEffect(() => {
    if (!onClose) return;
    const away = (e: MouseEvent) => {
      if (!box.current?.contains(e.target as Node)) onClose();
    };
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    document.addEventListener("mousedown", away);
    document.addEventListener("keydown", esc);
    return () => {
      document.removeEventListener("mousedown", away);
      document.removeEventListener("keydown", esc);
    };
  }, [onClose]);

  return (
    <div ref={box} className="text-xs">
      {error ? <p className="px-2 py-1.5 text-[#fb4934]">{error}</p> : null}
      {list === null && !error ? <p className="px-2 py-1.5 text-[#a89984]">Loading your workspaces…</p> : null}
      {bastions.map((b) => {
        const why = noAdminShell(b);
        return (
          <button
            key={`admin/${b.host_id}`}
            type="button"
            disabled={Boolean(why)}
            onClick={() => onPickAdmin(b)}
            title={why ?? `An admin shell on ${b.host_name} for kubectl and the cluster's logs; it is recorded in the bastion's session logs`}
            className="flex w-full min-w-0 items-center gap-2 rounded px-2 py-1.5 text-left hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <SquareTerminal className="size-3.5 shrink-0 text-[#dc9723]" />
            <span className="min-w-0">
              <span className="block truncate font-mono text-[#ebdbb2]">admin</span>
              <span className="block truncate text-[11px] text-[#928374]">{why ?? `on ${b.host_name}, recorded`}</span>
            </span>
          </button>
        );
      })}
      {bastions.length > 0 && list !== null && (list.length > 0 || clusters.length > 0) ? <div className="mx-2 my-1 border-t border-white/10" /> : null}
      {list !== null && list.length === 0 && clusters.length === 0 && bastions.length === 0 ? (
        <p className="px-2 py-1.5 text-[#a89984]">
          No workspaces yet. Add a host that runs them on the{" "}
          <a href="/hosts" className="text-[#83a598] hover:underline">
            hosts page
          </a>{" "}
          to make one on.
        </p>
      ) : null}
      {list?.map((w) => {
        const key = `${w.cluster_id || w.host_id}/${w.name}`;
        const why = noShell(w);
        const cantClose = noClose(w);
        const stopped = w.state === "stopped";
        const busy = powering === key;
        return (
          <div key={key}>
            <div className="group flex items-center rounded hover:bg-white/10">
              <button
                type="button"
                disabled={Boolean(why)}
                onClick={() => onPick(w)}
                title={why ?? `A shell in ${w.name}, as ${w.user || "you"}, called ${nameFor(w)}; rename it in the bar`}
                className="flex min-w-0 flex-1 items-center gap-2 px-2 py-1.5 text-left disabled:cursor-not-allowed disabled:opacity-50"
              >
                <SquareTerminal className="size-3.5 shrink-0 text-[#a89984]" />
                <span className="min-w-0">
                  <span className="block truncate font-mono text-[#ebdbb2]">{w.name}</span>
                  <span className="block truncate text-[11px] text-[#928374]">
                    {busy ? (stopped ? "Starting…" : "Stopping…") : (why ?? `on ${w.host_name}`)}
                  </span>
                </span>
              </button>
              {stopped ? (
                <Button
                  size="xs"
                  variant="ghost"
                  disabled={Boolean(cantClose) || busy}
                  onClick={() => void power(w, key, "start")}
                  title={cantClose ?? `Start ${w.name}, with its home as you left it`}
                  aria-label={`Start the workspace ${w.name}`}
                  className="mr-1 shrink-0 text-[#b8bb26] hover:text-[#b8bb26]"
                >
                  <Play className="size-3" />
                  Start
                </Button>
              ) : (
                <button
                  type="button"
                  disabled={Boolean(cantClose) || busy}
                  onClick={() => void power(w, key, "stop")}
                  title={cantClose ?? `Stop ${w.name} and its shells; its home stays for when you start it again`}
                  aria-label={`Stop the workspace ${w.name}`}
                  className={`mr-0.5 shrink-0 rounded p-1 text-[#a89984] hover:text-[#ebdbb2] focus-visible:visible disabled:cursor-not-allowed disabled:opacity-50 ${
                    busy ? "visible" : "invisible group-hover:visible"
                  }`}
                >
                  <Square className="size-3.5" />
                </button>
              )}
              <button
                type="button"
                disabled={Boolean(cantClose)}
                onClick={() => setAsking(asking === key ? null : key)}
                title={cantClose ?? `Close ${w.name}`}
                aria-label={`Close the workspace ${w.name}`}
                aria-expanded={asking === key}
                className={`mr-1.5 shrink-0 rounded p-1 text-[#a89984] hover:text-[#fb4934] focus-visible:visible disabled:cursor-not-allowed disabled:opacity-50 ${
                  asking === key ? "visible text-[#fb4934]" : "invisible group-hover:visible"
                }`}
              >
                <Trash2 className="size-3.5" />
              </button>
            </div>
            {powerError?.key === key ? (
              <p role="alert" className="mx-2 mb-1.5 text-[#fb4934]">
                {powerError.message}
              </p>
            ) : null}
            {asking === key ? (
              <CloseWorkspace
                w={w}
                onCancel={() => setAsking(null)}
                onClosed={() => {
                  setAsking(null);
                  onClosed(w);
                }}
              />
            ) : null}
          </div>
        );
      })}
      {list !== null && clusters.length > 0 ? (
        making ? (
          <MakeWorkspace
            clusters={clusters}
            list={list}
            user={user}
            onCancel={() => setMaking(false)}
            onMade={() => {
              setMaking(false);
              onChanged();
            }}
          />
        ) : (
          <button
            type="button"
            onClick={() => setMaking(true)}
            className="mt-0.5 flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-[#a89984] hover:bg-white/10 hover:text-[#ebdbb2]"
          >
            <Plus className="size-3.5 shrink-0" />
            New workspace
          </button>
        )
      ) : null}
    </div>
  );
}

/**
 * A new workspace: its name, who you are in it, and which cluster when you
 * have more than one. Its host makes it as `uz ws up` would, with a home
 * of its own that stays when it's stopped.
 */
function MakeWorkspace({
  clusters,
  list,
  user: suggested,
  onCancel,
  onMade,
}: {
  clusters: WorkspaceCluster[];
  list: Workspace[];
  user: string;
  onCancel?: () => void;
  onMade: () => void;
}) {
  const [clusterId, setClusterId] = useState(() => (clusters.find((c) => !noMake(c)) ?? clusters[0])?.cluster_id ?? "");
  const cluster = clusters.find((c) => c.cluster_id === clusterId) ?? clusters[0];
  const [name, setName] = useState(() => freeName(list, clusterId));
  const [user, setUser] = useState(suggested);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ReactNode>("");
  if (!cluster) return null;
  const taken = list.some((w) => w.cluster_id === cluster.cluster_id && w.name === name);
  const why =
    noMake(cluster) ??
    (!validName(name)
      ? "A name is up to 50 lowercase letters, digits and dashes, with no dash at either end."
      : taken
        ? `There's a workspace ${name} there already.`
        : !validUser(user)
          ? "Who you are in it is a login name: up to 32 lowercase letters, digits, _ and -, starting with a letter, and not root."
          : null);
  const make = async () => {
    if (why) return;
    setBusy(true);
    setError("");
    try {
      await post(makePath(cluster.host_id, name), { user });
      onMade();
    } catch (err) {
      setError(problem(err));
      setBusy(false);
    }
  };
  const field =
    "w-full min-w-0 rounded border border-white/15 bg-[#1d2021] px-1.5 py-1 font-mono text-xs text-[#ebdbb2] outline-none focus:border-[#dc9723]/60";
  return (
    <form
      aria-label="New workspace"
      className="mx-1.5 my-1.5 space-y-2 rounded border border-white/10 bg-[#1d2021] p-2 text-[#d5c4a1]"
      onSubmit={(e) => {
        e.preventDefault();
        void make();
      }}
    >
      <label className="block">
        <span className="mb-0.5 block text-[11px] text-[#a89984]">Name</span>
        <input
          autoFocus
          value={name}
          disabled={busy}
          maxLength={50}
          onChange={(e) => setName(e.target.value.trim().toLowerCase())}
          onKeyDown={(e) => e.stopPropagation()}
          className={field}
        />
      </label>
      <label className="block">
        <span className="mb-0.5 block text-[11px] text-[#a89984]">You in it, with sudo</span>
        <input
          value={user}
          disabled={busy}
          maxLength={32}
          onChange={(e) => setUser(e.target.value.trim().toLowerCase())}
          onKeyDown={(e) => e.stopPropagation()}
          className={field}
        />
      </label>
      {clusters.length > 1 ? (
        <label className="block">
          <span className="mb-0.5 block text-[11px] text-[#a89984]">On the cluster of</span>
          <select
            value={cluster.cluster_id}
            disabled={busy}
            onChange={(e) => {
              setClusterId(e.target.value);
              setName(freeName(list, e.target.value));
            }}
            className={field}
          >
            {clusters.map((c) => (
              <option key={c.cluster_id} value={c.cluster_id}>
                {c.host_name}
                {noMake(c) ? " (not connected)" : ""}
              </option>
            ))}
          </select>
        </label>
      ) : (
        <p className="text-[11px] text-[#928374]">On {cluster.host_name}&apos;s cluster, with a 20 GiB home that stays when you stop it.</p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" size="xs" disabled={busy || Boolean(why)} title={why ?? undefined}>
          {busy ? `Making ${name}…` : `Make ${name || "it"}`}
        </Button>
        {onCancel ? (
          <Button type="button" size="xs" variant="ghost" disabled={busy} onClick={onCancel}>
            Cancel
          </Button>
        ) : null}
      </div>
      {why && name && user ? <p className="text-[11px] text-[#928374]">{why}</p> : null}
      {error ? (
        <p role="alert" className="text-[#fb4934]">
          {error}
        </p>
      ) : null}
    </form>
  );
}

/** Asks before closing `w`, and whether its home goes too; then closes it. */
function CloseWorkspace({ w, onCancel, onClosed }: { w: Workspace; onCancel: () => void; onClosed: () => void }) {
  const [purge, setPurge] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ReactNode>("");
  const close = async () => {
    setBusy(true);
    setError("");
    try {
      await del(closePath(w.host_id, w.name, purge));
      onClosed();
    } catch (err) {
      setError(problem(err));
      setBusy(false);
    }
  };
  return (
    <div role="group" aria-label={`Close ${w.name}`} className="mx-1.5 mb-1.5 rounded border border-[#fb4934]/30 bg-[#1d2021] p-2 text-[#d5c4a1]">
      <p className="mb-2">
        Close <span className="font-mono text-[#ebdbb2]">{w.name}</span>? It stops and goes away, with any shells in it.{" "}
        {purge ? "Its home goes too." : `Its home stays, for the next workspace called ${w.name}.`}
      </p>
      <label className="mb-2 flex cursor-pointer items-start gap-2">
        <input type="checkbox" checked={purge} disabled={busy} onChange={(e) => setPurge(e.target.checked)} className="mt-0.5 accent-[#fb4934]" />
        <span>Delete its home too: everything in it, for good.</span>
      </label>
      <div className="flex flex-wrap gap-2">
        <Button size="xs" variant="destructive" disabled={busy} onClick={() => void close()}>
          {busy ? "Closing…" : purge ? `Close ${w.name} and delete its home` : `Close ${w.name}`}
        </Button>
        <Button size="xs" variant="ghost" disabled={busy} onClick={onCancel}>
          Cancel
        </Button>
      </div>
      {error ? (
        <p role="alert" className="mt-2 text-[#fb4934]">
          {error}
        </p>
      ) : null}
    </div>
  );
}

/** How often the empty page looks again while a cluster is on its way, and when none is. */
const COMING_EVERY_MS = 5000;
const IDLE_EVERY_MS = 30_000;

/** A host on its way to being your first cluster, as the empty page says it. */
type OnItsWay = { name: string; state: State; detail: string };

/**
 * The hosts on their way to running your workspaces: those enrolled to run
 * a cluster (`kubeState`) and not yet listed as one, and the cloud servers
 * made to be hosts that haven't called home yet.
 */
function onItsWay(hosts: HostList): OnItsWay[] {
  const way: OnItsWay[] = [];
  for (const h of hosts.hosts) {
    const kube = kubeState(h);
    if (!kube) continue;
    if (!h.online) way.push({ name: h.name, state: "drift", detail: "has gone quiet; the hosts page says when it was last heard" });
    else if (kube.state === "up") way.push({ name: h.name, state: "reconciling", detail: "runs Kubernetes; its cluster shows up here in a moment" });
    else if (kube.state === "trouble") way.push({ name: h.name, state: "failed", detail: kube.detail });
    else way.push({ name: h.name, state: "reconciling", detail: "is setting up Kubernetes (k3s), a minute or two" });
  }
  for (const s of hosts.coming ?? []) {
    if (!s.closing) way.push({ name: s.name, state: "reconciling", detail: `is booting at ${providerLabel(s.provider)} and installing the uzcode daemon` });
  }
  return way;
}

/**
 * No workspaces yet: make the first one here, or get a cluster to make it
 * on. While there's none, it says which host is on its way to being one and
 * how far it got, and looks again (`onChanged` lists the clusters again) so
 * the form to make one is here as soon as the cluster is.
 */
function Empty({ clusters, user, onMade, onChanged }: { clusters: WorkspaceCluster[]; user: string; onMade: () => void; onChanged: () => void }) {
  const [way, setWay] = useState<OnItsWay[]>([]);
  const [tick, setTick] = useState(0);
  const none = clusters.length === 0;
  useEffect(() => {
    if (!none) return;
    const ctl = new AbortController();
    get<HostList>(hostsPath({ search: "", filter: "all", sort: "name", offset: 0, limit: 50 }), ctl.signal)
      .then((l) => setWay(onItsWay(l)))
      .catch(() => {});
    return () => ctl.abort();
  }, [none, tick]);
  useEffect(() => {
    if (!none) return;
    const t = setTimeout(
      () => {
        onChanged();
        setTick((n) => n + 1);
      },
      way.length > 0 ? COMING_EVERY_MS : IDLE_EVERY_MS,
    );
    return () => clearTimeout(t);
  }, [none, tick, way.length, onChanged]);

  return (
    <div className="mx-auto max-w-xl p-6 text-sm">
      <Boxes className="mb-3 size-6 text-[#a89984]" strokeWidth={1.5} />
      <h1 className="mb-2 text-base text-[#ebdbb2]">A shell in your workspaces, from any browser</h1>
      <p className="mb-4 text-[#a89984]">
        Your dev containers on your own cluster show up here, with a terminal a click away. Nothing is opened to the internet:
        the uzcode daemon on the cluster's controller calls out to us, and your shell rides that.
      </p>
      {clusters.length > 0 ? (
        <div className="max-w-sm rounded-md border border-white/10 p-1 text-xs">
          <MakeWorkspace clusters={clusters} list={[]} user={user} onMade={onMade} />
        </div>
      ) : way.length > 0 ? (
        <div aria-live="polite" aria-label="Your cluster on its way">
          <p className="mb-2 text-[#d5c4a1]">Your cluster is on its way:</p>
          <ul className="mb-4 space-y-1.5">
            {way.map((w) => (
              <li key={w.name} className="flex items-start gap-2 text-[#a89984]">
                <Dot state={w.state} className="mt-1.5 size-1.5 shrink-0" />
                <span>
                  <span className="font-mono text-[#ebdbb2]">{w.name}</span> {w.detail}
                </span>
              </li>
            ))}
          </ul>
          <p className="text-[#928374]">
            The form for your first workspace shows up here by itself once it&apos;s ready; this page looks again every few
            seconds. The{" "}
            <a href="/hosts" className="text-[#83a598] hover:underline">
              hosts page
            </a>{" "}
            has the details.
          </p>
        </div>
      ) : (
        <ol className="list-decimal space-y-2 pl-5 text-[#a89984]">
          <li>
            Add a host on the{" "}
            <a href="/hosts" className="text-[#83a598] hover:underline">
              hosts page
            </a>
            , with &ldquo;Run workspaces on it&rdquo; ticked: a cloud server made there, or a machine of your own with one
            command.
          </li>
          <li>It sets up Kubernetes by itself, and shows up here within a few minutes, ready for your first workspace.</li>
        </ol>
      )}
    </div>
  );
}

/** One pane of a shell tab, as the page shows it over the pane. */
type Sub = { container: HTMLDivElement; life: ShellLife; status: string };

type MenuItems = ReturnType<NonNullable<import("restty").ResttySurfaceConfig["contextMenu"]>["getItems"]>;

const MAC = typeof navigator !== "undefined" && /mac/i.test(navigator.platform);

/**
 * One shell tab: its terminal, kept running when another is in front
 * (hidden, not taken down, so it keeps its size and what it showed). It
 * splits into panes, from the right-click menu or the keys (`paneKey`), and
 * each pane is a shell of its own in the same workspace, on a ticket of its
 * own. A pane whose shell exits closes, unless it's the last.
 */
function Pane({
  tab,
  label,
  active,
  focusTick,
  onLife,
}: {
  tab: Tab;
  label: string;
  active: boolean;
  focusTick: number;
  onLife: (id: number, life: Life) => void;
}) {
  const { id, host, ws } = tab;
  const root = useRef<HTMLDivElement>(null);
  const term = useRef<Restty | null>(null);
  const [loading, setLoading] = useState<string | null>("Loading the terminal…");
  const [subs, setSubs] = useState<Record<number, Sub>>({});
  /** Opens a pane's shell again; the terminal sets it once it's made. */
  const reopen = useRef<(pane: number) => void>(() => {});
  /** Does what a pane key says; the terminal sets it once it's made. */
  const act = useRef<(what: PaneAction) => void>(() => {});

  // The tab's dot: its panes taken together.
  useEffect(() => {
    const life = tabLife(Object.values(subs).map((s) => s.life));
    if (life) onLife(id, life);
  }, [id, subs, onLife]);

  useEffect(() => {
    if (!root.current) return;
    let gone = false;
    let made: Restty | null = null;
    /** How each pane's shell ended, the first word heard; while it's over. */
    const ended = new Map<number, { why: string; clean: boolean }>();
    /** Panes on their way out: what their sockets say as they go is no news. */
    const closing = new Set<number>();
    const patch = (pane: number, sub: Partial<Sub>) =>
      setSubs((ss) => (ss[pane] ? { ...ss, [pane]: { ...ss[pane]!, ...sub } } : ss));

    const close = (pane: number) => {
      if (!made || made.getPanes().length <= 1) return false;
      closing.add(pane);
      return made.closePane(pane);
    };
    const end = (pane: number, why: string, clean = false) => {
      if (gone || closing.has(pane) || !made?.getPaneById(pane)) return;
      // A shell that exited takes its pane with it, while there are others.
      if (clean && close(pane)) return;
      if (!ended.has(pane)) ended.set(pane, { why, clean });
      const first = ended.get(pane)!;
      patch(pane, { life: { phase: "over", ...first }, status: "" });
    };
    const open = async (pane: number) => {
      ended.delete(pane);
      patch(pane, { life: { phase: "opening" }, status: "Connecting…" });
      try {
        const { ticket, passkey } = await post<{ ticket: string; passkey?: PasskeyChallenge }>(ticketPath(host, ws));
        // An admin shell's kubectl gets its token from the cluster for a
        // touch of your passkey (#152).
        let assertion: string | undefined;
        if (passkey) {
          patch(pane, { status: "Touch your passkey for kubectl…" });
          try {
            assertion = await touch(passkey);
          } catch (err) {
            if (!(err instanceof DOMException)) throw err;
            throw new Error("No passkey touched, so no admin shell; open it again to try once more.");
          }
        }
        const p = made?.pane(pane);
        if (gone || !p || closing.has(pane)) return;
        p.clearScreen();
        p.connectPty(shellSocketUrl(apiUrl(), ticket, assertion));
      } catch (err) {
        end(pane, (err as Error).message);
      }
    };
    const split = (pane: number, direction: "vertical" | "horizontal") => made?.splitPane(pane, direction);

    const items = (pane: number): MenuItems => {
      const p = made?.pane(pane);
      const more: MenuItems = ended.has(pane) ? ["separator", { label: "Open Again", action: () => void open(pane) }] : [];
      return [
        { label: "Copy", action: () => void p?.copySelectionToClipboard() },
        { label: "Paste", action: () => void p?.pasteFromClipboard() },
        "separator",
        { label: "Split Right", shortcut: paneKeyLabel("split-right", MAC), action: () => void split(pane, "vertical") },
        { label: "Split Down", shortcut: paneKeyLabel("split-down", MAC), action: () => void split(pane, "horizontal") },
        { label: "Close Pane", enabled: (made?.getPanes().length ?? 0) > 1, danger: true, action: () => void close(pane) },
        "separator",
        { label: "Find", action: () => p?.openSearch() },
        { label: "Clear Screen", action: () => p?.clearScreen() },
        ...more,
      ];
    };

    import("restty")
      .then(({ Restty, getBuiltinTheme, createWebSocketPtyTransport }) => {
        if (gone || !root.current) return;
        // restty's own transport, one per pane, told apart so the page
        // knows which shell ended and why.
        const transportFor = (pane: number) => {
          const base = createWebSocketPtyTransport();
          const transport: typeof base = {
            ...base,
            connect(options) {
              const cb = options.callbacks;
              return base.connect({
                ...options,
                callbacks: {
                  ...cb,
                  onConnect() {
                    patch(pane, { life: { phase: "open" }, status: "" });
                    cb.onConnect?.();
                  },
                  onError(message, errors) {
                    end(pane, message || "The shell couldn't open.");
                    cb.onError?.(message, errors);
                  },
                  onExit(code) {
                    end(pane, endedWith(code), code === 0);
                    cb.onExit?.(code);
                  },
                  onDisconnect() {
                    end(pane, "The connection dropped.");
                    cb.onDisconnect?.();
                  },
                },
              });
            },
          };
          return transport;
        };
        made = new Restty({
          root: root.current,
          surface: {
            createInitialPane: { focus: false },
            // Our own keys (`paneKey`): restty's Ctrl+D would take the
            // shell's end of input.
            shortcuts: false,
            searchUi: true,
            contextMenu: { getItems: (pane) => items(pane.id) },
            paneStyles: {
              splitBackground: "#282828",
              paneBackground: "#282828",
              dividerColor: "#504945",
              dividerThicknessPx: 2,
              inactivePaneOpacity: 0.8,
            },
            events: {
              onPaneCreated(pane) {
                setSubs((ss) => ({ ...ss, [pane.id]: { container: pane.container, life: { phase: "opening" }, status: "Connecting…" } }));
                void open(pane.id);
              },
              onPaneClosed(pane) {
                closing.delete(pane.id);
                ended.delete(pane.id);
                setSubs(({ [pane.id]: _, ...others }) => others);
              },
            },
          },
          terminal: {
            renderer: "auto",
            fontSize: 15,
            fonts: FONTS,
            ligatures: false,
            theme: getBuiltinTheme("Gruvbox Dark") ?? undefined,
            maxScrollbackBytes: 10_000_000,
          },
          services: ({ id: pane }) => ({ ptyTransport: transportFor(pane) }),
        });
        term.current = made;
        reopen.current = (pane) => void open(pane);
        act.current = (what) => {
          if (!made) return;
          const at = made.getFocusedPane() ?? made.getActivePane();
          if (what === "split-right" || what === "split-down") {
            if (at) split(at.id, what === "split-right" ? "vertical" : "horizontal");
            return;
          }
          const to = paneAfter(made.getPanes().map((p) => p.id), at?.id ?? null, what === "next" ? 1 : -1);
          if (to !== null) made.markPaneFocused(to, { focus: true });
        };
        setLoading(null);
      })
      .catch((err: Error) => {
        const why = `The terminal didn't load: ${err.message}`;
        setLoading(why);
        onLife(id, { phase: "over", why, clean: false });
      });
    return () => {
      gone = true;
      made?.destroy();
      term.current = null;
    };
    // Made once per shell tab; the tab's workspace never changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // In front: the keys go here. Again after full screen comes or goes, the
  // bar shows or hides, or the same shell is picked again.
  useEffect(() => {
    if (!active) return;
    const t = setTimeout(() => term.current?.focus(), 0);
    return () => clearTimeout(t);
  }, [active, focusTick, loading]);

  // In front: the pane keys split and go between panes, before the shell
  // sees them.
  useEffect(() => {
    if (!active) return;
    const key = (e: KeyboardEvent) => {
      if (!(e.target instanceof Node) || !root.current?.contains(e.target)) return;
      const what = paneKey(e, MAC);
      if (!what) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      if (e.repeat && what.startsWith("split")) return;
      act.current(what);
    };
    window.addEventListener("keydown", key, { capture: true });
    return () => window.removeEventListener("keydown", key, { capture: true });
  }, [active]);

  return (
    <div className={`absolute inset-0 ${active ? "" : "pointer-events-none invisible"}`} aria-hidden={!active}>
      <div ref={root} className="absolute inset-0 p-1.5" aria-label={`A shell in ${label}`} />
      {loading ? <Note>{loading}</Note> : null}
      {Object.entries(subs).map(([pane, sub]) =>
        createPortal(<PaneNote sub={sub} onOpen={() => reopen.current(Number(pane))} />, sub.container, pane),
      )}
    </div>
  );
}

/** Over one pane: how its shell is coming along, or why it's over and a way back. */
function PaneNote({ sub, onOpen }: { sub: Sub; onOpen: () => void }) {
  if (sub.life.phase === "over") {
    return (
      <div className="absolute right-3 bottom-3 z-10 flex max-w-[min(90%,48ch)] items-center gap-3 rounded-md border border-white/10 bg-[#1d2021]/95 px-3 py-2 text-sm text-[#d5c4a1] shadow">
        <span role="status">{sub.life.why}</span>
        <Button size="sm" variant="secondary" onClick={onOpen} className="shrink-0 gap-2">
          <RotateCcw />
          Open again
        </Button>
      </div>
    );
  }
  return sub.status ? <Note>{sub.status}</Note> : null;
}

/**
 * A shell's name, being typed: Enter or a click away keeps it, Esc puts the
 * old one back. Blank goes back to the workspace's name.
 */
function NameInput({
  value,
  placeholder,
  onDone,
}: {
  value: string;
  placeholder: string;
  /** The name typed, or null when Esc took it back. */
  onDone: (name: string | null) => void;
}) {
  const done = useRef(false);
  const finish = (name: string | null) => {
    if (done.current) return;
    done.current = true;
    // Left as the workspace's name: no name of its own.
    onDone(name !== null && name.trim() === placeholder ? "" : name);
  };
  return (
    <input
      autoFocus
      defaultValue={value || placeholder}
      maxLength={SHELL_NAME_MAX}
      placeholder={placeholder}
      aria-label="The shell's name"
      onFocus={(e) => e.currentTarget.select()}
      onKeyDown={(e) => {
        e.stopPropagation();
        if (e.key === "Enter") finish(e.currentTarget.value);
        else if (e.key === "Escape") finish(null);
      }}
      onBlur={(e) => finish(e.currentTarget.value)}
      className="min-w-0 flex-1 rounded border border-[#dc9723]/60 bg-[#1d2021] px-1.5 py-0.5 font-mono text-xs text-[#ebdbb2] outline-none"
    />
  );
}

function Note({ children }: { children: ReactNode }) {
  return (
    <div className="pointer-events-none absolute right-3 bottom-3 z-10 rounded bg-[#1d2021]/90 px-2 py-0.5 font-mono text-xs text-[#a89984]">
      {children}
    </div>
  );
}
