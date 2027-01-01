// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

import { OURS, type Links } from "../src/lib/links.js";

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
  /**
   * Where the pages' links out go, for whoever runs this console (FORGE_URL,
   * REPO_URL, PRIVACY_URL); ours unless set. The forge goes with the
   * repository, until it's named.
   */
  links: Links;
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

/** The links out, `publicUrl` being this console. */
function linksOut(env: NodeJS.ProcessEnv, publicUrl: string): Links {
  const at = (name: string) => {
    const url = link(name, env[name]);
    return url && trim(url);
  };
  let repo = at("REPO_URL") ?? OURS.repo;
  if (!/^\/.*[^/]\/[^/]+$/.test(new URL(repo).pathname)) {
    console.error(`REPO_URL is left out: ${repo} isn't a repository's address, like ${OURS.repo}`);
    repo = OURS.repo;
  }
  // Our own page named in full is still our own page: nowhere to send it on to.
  const privacy = link("PRIVACY_URL", env.PRIVACY_URL);
  return {
    repo,
    // The repository's last two parts are its owner and its name.
    forge: at("FORGE_URL") ?? repo.replace(/\/[^/]+\/[^/]+$/, ""),
    privacy: privacy && trim(privacy) !== `${publicUrl}${OURS.privacy}` ? privacy : OURS.privacy,
  };
}

export function load(env: NodeJS.ProcessEnv = process.env): Config {
  const apiUrl = trim(env.API_URL || "http://localhost:8000");
  const publicUrl = trim(env.PUBLIC_URL ?? "http://localhost:8080");
  return {
    port: Number(env.PORT ?? 8080),
    version: env.VERSION || "dev",
    publicUrl,
    apiUrl,
    apiInternalUrl: trim(env.API_INTERNAL_URL || apiUrl),
    servicesUrl: link("SERVICES_URL", env.SERVICES_URL),
    links: linksOut(env, publicUrl),
  };
}
