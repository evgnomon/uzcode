// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// The console's shortcut keys: one letter per page, pressed anywhere without
// modifiers (except while typing). Every button that carries one shows it in a
// small thin box after its label, and the footer at the bottom of the page
// lists them all.

import { useEffect, useMemo, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { navigate, useLocation } from "@/lib/router";
import { useMe, useServicesUrl, type Me } from "@/lib/api";
import { lockedPage, UPGRADE } from "@/lib/membership";
import { nextTheme, useTheme } from "@/lib/theme";

/** One shortcut: the key that presses it, what it reads as, where it lands. */
export type Hotkey = {
  /** The single character pressed, e.g. "h". */
  key: string;
  /** What it's called in the footer, e.g. "Home". */
  label: string;
  /** The page it goes to, if it's a page; another site's address is a link there. */
  href?: string;
  /** Only for the logged in, or only for the others. */
  for?: "members" | "visitors";
  /** Other words the command palette (Ctrl+Shift+P) finds it by. */
  keywords?: string;
  /** Only for who holds this permission (lib/iam's name). */
  needs?: string;
};

/** The console's keys, in the order the footer lists them. */
export const HOTKEYS: Hotkey[] = [
  { key: "h", label: "Home", href: "/", keywords: "start landing uzcode" },
  { key: "d", label: "Docs", href: "/docs", keywords: "how it works under the hood uz uzcoded commands" },
  { key: "y", label: "Why", href: "/why", keywords: "agi hgl hglz btc principles" },
  { key: "o", label: "Hosts", href: "/hosts", for: "members", keywords: "machines servers nodes" },
  { key: "g", label: "Groups", href: "/groups", for: "members", keywords: "node groups autoscaler nodes cost rotate cluster" },
  { key: "w", label: "Workspaces", href: "/workspaces", for: "members", keywords: "shells terminal ws" },
  { key: "k", label: "Work", href: "/work", for: "members", needs: "work.read", keywords: "work packages board drive backlog approve review" },
  { key: "a", label: "Account", href: "/account", for: "members", keywords: "profile settings billing" },
  { key: "l", label: "Log in", href: "/login", for: "visitors", keywords: "sign in" },
  { key: "s", label: "Sign up", href: "/signup", for: "visitors", keywords: "register create account" },
  { key: "t", label: "Theme" },
];

/**
 * The console's keys, with "p" to services on uzcode at `services`, second
 * in the list, where there is such a link.
 */
export function hotkeysWith(services: string | null): Hotkey[] {
  if (!services) return HOTKEYS;
  const link: Hotkey = { key: "p", label: "Services", href: services, keywords: "support help pricing plans price cost" };
  return [...HOTKEYS.slice(0, 1), link, ...HOTKEYS.slice(1)];
}

/** The keys this console has. */
export function useKeys(): Hotkey[] {
  const services = useServicesUrl();
  return useMemo(() => hotkeysWith(services), [services]);
}

/** Whether a key goes to another site. */
export const isLink = (k: Hotkey) => /^https?:/.test(k.href ?? "");

/**
 * Whether a key is for whoever is looking (`member` is null until the page
 * knows), holding `permissions`.
 */
export const forWho = (k: Hotkey, member: boolean | null, permissions?: readonly string[]) =>
  (!k.for || (member !== null && member === (k.for === "members"))) && (!k.needs || Boolean(permissions?.includes(k.needs)));

/**
 * Whether a key's page needs a membership `me` hasn't got: it's shown
 * locked, and goes to the account page to upgrade (UPGRADE) instead.
 */
export const isLocked = (k: Hotkey, me: Me | null) => Boolean(k.href && me?.user && lockedPage(k.href, me.membership));

/** Where a key's page goes for `me`: the page, or the upgrade when it's locked. */
export const hrefFor = (k: Hotkey, me: Me | null) => (isLocked(k, me) ? UPGRADE : k.href);

/** True when a keypress would be typed rather than pressed, so no shortcut takes it. */
const typing = (el: EventTarget | null) =>
  el instanceof HTMLElement && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable);

/**
 * Listens for the shortcut keys while the page is up: a letter on its own goes
 * to its page, and "t" cycles the theme. Nothing happens while typing, with a
 * modifier held, or before the page knows who's looking.
 */
export function useHotkeys() {
  const { path } = useLocation();
  const { me } = useMe();
  const [theme, setTheme] = useTheme();
  const keys = useKeys();
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || e.shiftKey || e.repeat || typing(e.target)) return;
      const hot = keys.find((k) => k.key === e.key);
      if (!hot) return;
      // The keys of pages that aren't for you right now don't go anywhere.
      if (!forWho(hot, me ? Boolean(me.user) : null, me?.permissions)) return;
      e.preventDefault();
      if (!hot.href) {
        setTheme(nextTheme(theme));
        return;
      }
      const to = hrefFor(hot, me)!;
      if (to !== path) navigate(to);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [path, me, theme, setTheme, keys]);
}

/**
 * Ctrl+Enter (Cmd+Enter on a Mac) in any box of a form posts it, as pressing
 * its button does: for the form's onKeyDown. While that button can't be
 * pressed, nothing is posted.
 */
export function postsOnCtrlEnter(e: ReactKeyboardEvent<HTMLFormElement>) {
  if (e.key !== "Enter" || !(e.ctrlKey || e.metaKey) || !typing(e.target)) return;
  e.preventDefault();
  const send = e.currentTarget.querySelector<HTMLButtonElement>("button[type=submit]");
  if (!e.repeat && send && !send.disabled) e.currentTarget.requestSubmit(send);
}
