// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// The "you need access" page's words (src/pages/access.tsx): what's
// missing, for which site, and how to get it (ADR-0003).

/** How to get a permission, for the ones a membership doesn't give. */
const WAYS: Record<string, string> = {
  "login.forgejo":
    "It comes with staff access, not with a membership. Tell us a little about what you'd like to work on there, and we'll get back to you.",
};

/** For any other permission. */
const MEMBERSHIP = "A membership gives most of what uzcode.ai does; for the rest, ask us and we'll get back to you.";

/**
 * What the page's query says, checked: a permission's name (`area.action`)
 * and a host name, else empty, so the page never shows anything else.
 */
export function accessNeeded(query: URLSearchParams): { missing: string; site: string; way: string } {
  const missing = query.get("missing") ?? "";
  const site = query.get("site") ?? "";
  const ok = {
    missing: /^[a-z_]+\.[a-z_]+$/.test(missing) ? missing : "",
    site: /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/i.test(site) && site.length <= 253 ? site : "",
  };
  return { ...ok, way: WAYS[ok.missing] ?? MEMBERSHIP };
}

/** The mail asking for it: `subject=...&body=...`, for a mailto: link. */
export function accessAsk(missing: string, site: string, email?: string): string {
  const what = missing || "access";
  const where = site ? ` for ${site}` : "";
  const who = email ? ` My account is ${email}.` : "";
  const params = new URLSearchParams({
    subject: `Access: ${what}${where}`,
    body: `Hi! I'd like ${what}${where} on uzcode.ai.${who}\n\nWhat I'd like to work on: `,
  });
  // mailto: wants %20 for spaces, not +.
  return params.toString().replace(/\+/g, "%20");
}
