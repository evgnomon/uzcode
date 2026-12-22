// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// API keys: each carries the permissions picked for it, and at use never
// more than the account still has (lib/api, #166).

/** A key as `GET /auth/api-keys` lists it. */
export interface ApiKey {
  id: string;
  label: string;
  created_at: number;
  last_used_at: number | null;
  permissions: string[];
  expires_at: number | null;
  /** Made before keys carried permissions: it was given `hosts.enroll` only. */
  legacy: boolean;
}

/** What `uz daemon register` and the kube join need. */
export const REGISTER_HOSTS = ["hosts.enroll"];

/** A way to pick a key's permissions: one per use, or by hand. */
export type Preset = "register" | "agent" | "pick";

/** The permissions a preset gives, out of what the account has. */
export function presetPermissions(preset: Preset, have: string[], picked: string[]): string[] {
  if (preset === "register") return REGISTER_HOSTS.filter((p) => have.includes(p));
  if (preset === "agent") return [...have];
  return have.filter((p) => picked.includes(p));
}
