// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

/** `next` when it is a path on this site, so a login can't send anyone elsewhere. */
export function safeNext(next: unknown, fallback = "/account"): string {
  if (typeof next !== "string") return fallback;
  if (/^\/(?![/\\])/.test(next)) return next;
  return fallback;
}
