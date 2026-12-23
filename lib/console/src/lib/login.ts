// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

import { safeNext } from "./safe-next.js";

/**
 * The API's login (lib/api's `/auth/login`), which goes on to IAM
 * (iam.clusterlean.com), where people log in, sign up and reset their
 * password, and comes back to `next`, a path here. `signup` lands on IAM's
 * sign up first.
 */
export function loginUrl(api: string, next: string | null | undefined, signup = false): string {
  const query = new URLSearchParams({ next: safeNext(next) });
  if (signup) query.set("signup", "1");
  return `${api}/auth/login?${query}`;
}

/**
 * The membership page, at clusterlean.com's IAM (iam.clusterlean.com),
 * where people pay: through the API's `/auth/membership`, which knows
 * where IAM is, and back to `next`, a path here.
 */
export function membershipUrl(api: string, next: string | null | undefined): string {
  return `${api}/auth/membership?${new URLSearchParams({ next: safeNext(next) })}`;
}

/**
 * The account at clusterlean.com's IAM, through the API's `/auth/account`:
 * where people see and download everything kept on them, or (`delete`)
 * delete their account, on their own (#209).
 */
export function accountUrl(api: string, page?: "delete"): string {
  return page ? `${api}/auth/account?${new URLSearchParams({ page })}` : `${api}/auth/account`;
}
