// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// The console's HTTP side: the pages, as Vite built and prerendered them,
// sent to the right one for whoever is looking. It keeps no data: accounts,
// billing and nodes are the API's (lib/api), which the pages call straight
// from the browser. This server only asks the API who is logged in, to
// send them where they belong before a page loads.

import { Hono, type Context } from "hono";
import { serveStatic } from "@hono/node-server/serve-static";
import { HTTPException } from "hono/http-exception";
import { secureHeaders } from "hono/secure-headers";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type { Config } from "./config.js";
import { safeNext } from "../src/lib/safe-next.js";
import { hostOf, LINK_METAS, OURS, type Links } from "../src/lib/links.js";
import { loginUrl } from "../src/lib/login.js";
import { lockedPage, UPGRADE, type Membership } from "../src/lib/membership.js";

/** The pages the app in src/ has; any other path gets it with a 404. */
export const PAGES = ["/", "/why", "/docs", "/privacy", "/login", "/signup", "/forgot", "/account", "/hosts", "/groups", "/workspaces", "/work", "/access"];

/**
 * Pages for the logged in, and the ones for the logged out. Of the first,
 * the ones that need a membership (LOCKED_PAGES) send an account without
 * one to the account page to upgrade.
 */
const MEMBERS = ["/account", "/hosts", "/groups", "/workspaces", "/work"];
const VISITORS = ["/login", "/signup", "/forgot"];

/** The page with the terminals on it: your workspaces and their shells. */
export const SHELL = "/workspaces";

/** Where the shells were before they moved in with the workspaces. */
const OLD_SHELL = "/shell";

/** Where the prices were before they left for whoever sells services (ADR-0007). */
const OLD_PRICING = "/pricing";

/** The <meta> the pages read the API's address from (src/lib/api.tsx). */
export const API_META = "uz-api";
/** And the one with the address of services on uzcode, when there is one. */
export const SERVICES_META = "uz-services";

/** What the server calls the API with; tests hand in their own. */
export type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/** Who the browser is, as far as sending it somewhere goes. */
export type Visitor = { user: boolean; membership?: Membership | null };

/**
 * Who the browser sending `cookie` is, by asking the API: logged in or
 * not, and their membership. Null when it can't say, and then nobody is
 * sent anywhere.
 */
export async function whoIs(config: Config, cookie: string | undefined, fetchApi: Fetch): Promise<Visitor | null> {
  if (!cookie?.includes("uz_session=")) return { user: false };
  try {
    const res = await fetchApi(`${config.apiInternalUrl}/account`, {
      headers: { cookie },
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) return null;
    const me = (await res.json()) as { user: unknown; membership?: Membership | null };
    return { user: me.user !== null, membership: me.membership };
  } catch {
    return null;
  }
}

const escaped = (s: string) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

/**
 * Our links in a page rendered ahead of time (src/prerender.tsx), which can't
 * know another owner's: the repository's, as it is or going on into it, the
 * place its label names, and the notice's.
 */
const RENDERED = new RegExp([`${OURS.repo}(?=["/])`, hostOf(OURS.repo), `(?<=href=")${OURS.privacy}(?=")`].join("|").replaceAll(".", "\\."), "g");

/** `html` with `links` where it has ours, in one go, so none is taken for another. */
function withLinks(html: string, { repo, privacy }: Links): string {
  const theirs: Record<string, string> = { [OURS.repo]: repo, [hostOf(OURS.repo)]: hostOf(repo), [OURS.privacy]: privacy };
  return html.replace(RENDERED, (ours) => escaped(theirs[ours]!));
}

/** The page's HTML with the settings its scripts read in it, those that are set, and the owner's links. */
export function withSettings(html: string, { apiUrl, servicesUrl, links }: Pick<Config, "apiUrl" | "servicesUrl" | "links">): string {
  const own = (Object.keys(OURS) as (keyof Links)[]).filter((k) => links[k] !== OURS[k]);
  const settings = [[API_META, apiUrl], [SERVICES_META, servicesUrl], ...own.map((k) => [LINK_METAS[k], links[k]])];
  const metas = settings.filter(([, value]) => value).map(([name, value]) => `\n    <meta name="${name}" content="${escaped(value!)}" />`);
  return withLinks(html, links).replace("<head>", () => `<head>${metas.join("")}`);
}

/**
 * `clientDir` holds the built pages: index.html, assets/, public/'s files,
 * and pages/ with the ones src/prerender.tsx rendered ahead of time.
 */
export function createApp(config: Config, clientDir: string, fetchApi: Fetch = fetch): Hono {
  const app = new Hono();
  const files = new Map<string, Promise<string>>();
  const file = (name: string) => {
    if (!files.has(name)) files.set(name, readFile(join(clientDir, name), "utf8").then((html) => withSettings(html, config)));
    return files.get(name)!;
  };

  app.get("/healthz", (c) => c.text("ok"));
  // Which version this is, for anyone, and nothing else about the server.
  app.get("/version", (c) => c.json({ version: config.version }, 200, { "cache-control": "no-store" }));

  // The shell's terminal (restty) runs WebAssembly and puts <style>s of
  // its own in the page, so that page, and only it, allows both. It is
  // only ever loaded afresh, never reached from another page in place.
  const api = new URL(config.apiUrl).origin;
  const csp = (shell: boolean) =>
    secureHeaders({
      contentSecurityPolicy: {
        defaultSrc: ["'self'"],
        // The images of the documents packages hand in are the API's.
        imgSrc: ["'self'", api],
        connectSrc: ["'self'", api, api.replace(/^http/, "ws")],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        ...(shell ? { scriptSrc: ["'self'", "'wasm-unsafe-eval'"], styleSrc: ["'self'", "'unsafe-inline'"] } : {}),
      },
    });
  const strict = csp(false);
  const shell = csp(true);
  app.use((c, next) => (c.req.path === SHELL ? shell : strict)(c, next));

  // The pages. Vite names its bundles by their content, so they keep.
  app.get("/assets/*", serveStatic({ root: clientDir, onFound: (_, c) => c.header("cache-control", "public, max-age=31536000, immutable") }));

  // Old links to the shells, the shells they named with them.
  app.get(OLD_SHELL, (c) => c.redirect(`${SHELL}${new URL(c.req.url).search}`, 301));
  // Old links to the prices go to where services are offered. A 302, as the
  // address is a setting; without one the page is gone, a 404 as any other.
  const { servicesUrl } = config;
  if (servicesUrl) app.get(OLD_PRICING, (c) => c.redirect(servicesUrl));
  // Nor is our privacy notice anyone else's: theirs, when they have one.
  const { privacy } = config.links;
  if (privacy !== OURS.privacy) app.get(OURS.privacy, (c) => c.redirect(privacy));
  for (const path of MEMBERS) {
    app.get(path, async (c, next) => {
      const who = await whoIs(config, c.req.header("cookie"), fetchApi);
      if (who?.user === false) {
        // Back to the same place after logging in, the query (which shell) too.
        const search = new URL(c.req.url).search;
        return c.redirect(`/login?next=${path}${search ? encodeURIComponent(search) : ""}`);
      }
      if (who && lockedPage(path, who.membership)) return c.redirect(UPGRADE);
      await next();
    });
  }
  // Logging in, signing up and a forgotten password are IAM's: off to the
  // API's login, which goes on to IAM and back to `next`. Someone logged in
  // already goes straight on to `next`, when it's a page here.
  for (const path of VISITORS) {
    app.get(path, async (c, next) => {
      const who = await whoIs(config, c.req.header("cookie"), fetchApi);
      if (who?.user === true) return c.redirect(safeNext(c.req.query("next")));
      if (who?.user === false) return c.redirect(loginUrl(config.apiUrl, c.req.query("next"), path === "/signup"));
      await next();
    });
  }

  // A prerendered page if there is one, else the app renders it in the browser.
  const page = async (c: Context) => {
    const path = c.req.path;
    const known = PAGES.includes(path);
    const name = !known ? "404" : path === "/" ? "index" : path.slice(1);
    const html = await file(`pages/${name}.html`).catch(() => file("index.html"));
    c.header("cache-control", "no-cache");
    return c.html(html, known ? 200 : 404);
  };
  // A path with an extension is a file from public/, the rest are pages.
  app.get("*", async (c, next) => (/\.\w+$/.test(c.req.path) ? next() : page(c)));
  app.get("*", serveStatic({ root: clientDir, onFound: (_, c) => c.header("cache-control", "public, max-age=3600") }));
  app.get("*", page);

  app.onError((err, c) => {
    if (err instanceof HTTPException) return err.getResponse();
    console.error(err);
    return c.text("Something went wrong on our side. Please try again in a moment.", 500);
  });

  return app;
}
