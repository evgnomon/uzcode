// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// What only staff do (ADR-0001's `staff` zone, `catalog.sync`) isn't on the
// API's own address: the edge answers it with a 404 there, whatever token
// comes with it. It's on the same name's staff port, which the edge serves
// only to the mesh, through the bastion; anyone else gets a 403 there.

/** The port of the API's name that serves what only staff do. */
export const STAFF_PORT = 8443;

/**
 * Where the API at `api` serves what only staff do: the same name on
 * {@link STAFF_PORT}. An address with a port of its own, or plain HTTP (the
 * API run locally, with no edge in front), serves it itself.
 */
export function staffUrl(api: string): string {
  const url = new URL(api);
  if (url.protocol !== "https:" || url.port) return api;
  url.port = String(STAFF_PORT);
  return url.origin;
}
