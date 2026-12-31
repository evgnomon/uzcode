// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Talking to the API (lib/api), straight from the browser. Its address is
// in the page (server/app.ts puts it there); the session is its cookie.

import { createContext, useCallback, useContext, useEffect, useState, useSyncExternalStore, type ReactNode } from "react";
import { locked, type Membership } from "@/lib/membership";
import { staffUrl } from "@/lib/staff";

/** GET /account, as the API sends it. */
export interface Me {
  /** `username` is null for an account from before usernames, until it picks one. */
  user: { email: string; username: string | null } | null;
  /** Trial, paid, waived or none (lib/console/src/lib/membership.ts); null when logged out. */
  membership?: Membership | null;
  /** Paid for, as opposed to a trial or waived. */
  subscribed: boolean;
  /** What this session may do (lib/iam's names); absent when logged out. */
  permissions?: string[];
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    /** For a 403, the permission the account hasn't got (e.g. `hosts.enroll`). */
    readonly missing?: string,
    /** For a 403 for a staff permission the account holds: a passkey touch at IAM opens it. */
    readonly passkey = false,
  ) {
    super(message);
  }
}

const ON_OUR_SIDE = "Something went wrong on our side. Please try again in a moment.";

/** Where the API is: the page says, else the one `make -C lib/api run` starts. */
export function apiUrl(): string {
  if (typeof document === "undefined") return "";
  return document.querySelector<HTMLMetaElement>('meta[name="uz-api"]')?.content || "http://localhost:8000";
}

const servicesUrl = () => document.querySelector<HTMLMetaElement>('meta[name="uz-services"]')?.content || null;
const never = () => () => {};

/**
 * Where services on uzcode are offered, when this console has such a link
 * (server/config.ts's SERVICES_URL). It isn't known when a page is
 * prerendered, so there, and while hydrating, it's null.
 */
export const useServicesUrl = () => useSyncExternalStore(never, servicesUrl, () => null);

/** Calls the API with the session cookie; the reply's `detail` becomes an ApiError. */
async function call<T>(method: string, path: string, body?: unknown, signal?: AbortSignal, base = apiUrl()): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${base}${path}`, {
      method,
      credentials: "include",
      headers: body === undefined ? {} : { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    });
  } catch (err) {
    if (signal?.aborted) throw err;
    throw new ApiError("We can't reach uzcode.ai just now. Check your connection and try again.", 0);
  }
  const json = res.status === 204 ? {} : await res.json().catch(() => ({}));
  if (!res.ok)
    throw new ApiError(
      typeof json.detail === "string" ? json.detail : ON_OUR_SIDE,
      res.status,
      typeof json.missing === "string" ? json.missing : undefined,
      json.passkey === true,
    );
  return json as T;
}

/** POSTs `body` as JSON to the API. */
export const post = <T = unknown,>(path: string, body: unknown = {}) => call<T>("POST", path, body);

/** GETs from the API; `signal` lets a newer request cancel this one. */
export const get = <T = unknown,>(path: string, signal?: AbortSignal) => call<T>("GET", path, undefined, signal);

/** PUTs `body` as JSON to the API. */
export const put = <T = unknown,>(path: string, body: unknown) => call<T>("PUT", path, body);

/** DELETEs on the API. */
export const del = (path: string) => call<unknown>("DELETE", path);

/**
 * Where a login that touches a passkey at IAM goes, and comes back to `next`
 * (a path here): staff powers come only with one.
 */
export function passkeyLoginUrl(next: string): string {
  return `${apiUrl()}/auth/login?passkey=1&next=${encodeURIComponent(next)}`;
}

/**
 * POSTs to what only staff do, at its {@link staffUrl}. Off the mesh it can't
 * get there (the edge turns it away, a browser sees no answer), and an
 * account without the permission gets a 403: both are a `false`, not an
 * error, and so is no answer within `wait` ms. Staff on the mesh whose session
 * came without a passkey touch are sent to log in again with one, and come
 * back here. Any other error is thrown.
 */
export async function staffPost(path: string, body: unknown = {}, wait = 8000): Promise<boolean> {
  try {
    await call("POST", path, body, AbortSignal.timeout(wait), staffUrl(apiUrl()));
    return true;
  } catch (err) {
    if (err instanceof ApiError && err.status === 403 && err.passkey && typeof location !== "undefined") {
      location.assign(passkeyLoginUrl(location.pathname + location.search));
      return false;
    }
    if (!(err instanceof ApiError) || [0, 403, 404].includes(err.status)) return false;
    throw err;
  }
}

const MeContext = createContext<{ me: Me | null; refresh: () => Promise<void> }>({
  me: null,
  refresh: async () => {},
});

export function MeProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const refresh = useCallback(async () => {
    const res = await fetch(`${apiUrl()}/account`, { credentials: "include" }).catch(() => null);
    if (res?.ok) setMe((await res.json()) as Me);
  }, []);
  useEffect(() => void refresh(), [refresh]);
  return <MeContext.Provider value={{ me, refresh }}>{children}</MeContext.Provider>;
}

/** Who's looking, null until the first answer. */
export const useMe = () => useContext(MeContext);

/** Whether `me` is logged in and may use the pages that need a membership. */
export const isMember = (me: Me | null): boolean => Boolean(me?.user) && !locked(me?.membership);
