// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

export interface Config {
  port: number;
  /** What /version says: the image's own, from the commit it was built at. */
  version: string;
  /** Where the console is reached, e.g. https://uzcode.ai. */
  publicUrl: string;
  /** Where browsers reach the API, e.g. https://api.uzcode.ai; the pages call it straight. */
  apiUrl: string;
  /** Where this server reaches the API, e.g. http://api:8000 inside the cluster; defaults to apiUrl. */
  apiInternalUrl: string;
  /**
   * Where services on uzcode are offered, e.g. https://clusterlean.com/uzcode/,
   * for whoever runs this console and has such a page. Null without one:
   * then the menu has no entry for it and /pricing isn't there.
   */
  servicesUrl: string | null;
}

const trim = (url: string) => url.replace(/\/+$/, "");

/** A link given as a setting: an http(s) address as it is, or null. */
function link(name: string, value: string | undefined): string | null {
  const url = value?.trim();
  if (!url) return null;
  if (/^https?:$/.test(URL.parse(url)?.protocol ?? "")) return url;
  console.error(`${name} is left out: ${url} isn't an http(s) address`);
  return null;
}

export function load(env: NodeJS.ProcessEnv = process.env): Config {
  const apiUrl = trim(env.API_URL || "http://localhost:8000");
  return {
    port: Number(env.PORT ?? 8080),
    version: env.VERSION || "dev",
    publicUrl: trim(env.PUBLIC_URL ?? "http://localhost:8080"),
    apiUrl,
    apiInternalUrl: trim(env.API_INTERNAL_URL || apiUrl),
    servicesUrl: link("SERVICES_URL", env.SERVICES_URL),
  };
}
