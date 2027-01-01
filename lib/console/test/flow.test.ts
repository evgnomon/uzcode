// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// The pages as the server sends them, with the API answered by a fake.
// Signing up, logging in and billing are IAM's and tested there
// (lib/api, `make -C lib/api test`).

import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp, type Fetch } from "../server/app.js";
import { load } from "../server/config.js";

const cfg = load({ PUBLIC_URL: "http://console.test", API_URL: "http://api.test", API_INTERNAL_URL: "http://api.internal" });

let client: string;
let app: ReturnType<typeof createApp>;
/** What the fake API was asked. */
const calls: { url: string; init?: RequestInit }[] = [];
/** Whether the fake API is up. */
let apiUp = true;

const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status, headers: { "content-type": "application/json" } });

const fakeApi: Fetch = async (url, init) => {
  calls.push({ url, init });
  if (!apiUp) throw new Error("connection refused");
  const cookie = new Headers(init?.headers).get("cookie") ?? "";
  if (url === "http://api.internal/account") {
    // good: in the trial; over: the trial is over; waived: staff, as Hamed.
    const state = cookie.match(/uz_session=(good|over|waived)\b/)?.[1];
    if (!state) return json({ user: null, membership: null, subscribed: false });
    const membership = {
      good: { state: "trial", until: "2099-01-01T00:00:00Z" },
      over: { state: "none", until: "2000-01-01T00:00:00Z" },
      waived: { state: "waived", until: null },
    }[state];
    return json({ user: { email: "ada@example.com" }, membership, subscribed: false });
  }
  return json({ detail: "Not Found" }, 404);
};

before(async () => {
  client = await mkdtemp(join(tmpdir(), "console-client-"));
  await writeFile(join(client, "index.html"), "<!doctype html><html><head><title>console</title></head></html>");
  await mkdir(join(client, "pages"));
  await writeFile(join(client, "pages/index.html"), "<!doctype html><html><head><title>home, prerendered</title></head></html>");
  await writeFile(join(client, "pages/404.html"), "<!doctype html><html><head><title>not found, prerendered</title></head></html>");
  await writeFile(join(client, "icon.svg"), "<svg/>");
  await writeFile(join(client, "manifest.webmanifest"), "{}");
  await writeFile(join(client, "sw.js"), "");
  app = createApp(cfg, client, fakeApi);
});

after(async () => {
  if (client) await rm(client, { recursive: true });
});

const get = (path: string, cookie?: string) => app.request(path, { headers: cookie ? { cookie } : {} });

test("pages are prerendered when they can be, and know where the API is", async () => {
  const home = await get("/");
  assert.equal(home.status, 200);
  const html = await home.text();
  assert.match(html, /home, prerendered/);
  assert.match(html, /<meta name="uz-api" content="http:\/\/api.test" \/>/);
  assert.match(home.headers.get("content-security-policy") ?? "", /connect-src 'self' http:\/\/api.test/);

  const docs = await get("/docs");
  assert.equal(docs.status, 200);
  assert.match(await docs.text(), /<title>console<\/title>/, "the app renders it in the browser");

  const missing = await get("/nope");
  assert.equal(missing.status, 404);
  assert.match(await missing.text(), /not found, prerendered/);

  assert.equal((await get("/icon.svg")).status, 200);
  const manifest = await get("/manifest.webmanifest");
  assert.equal(manifest.status, 200, "the app is installable");
  assert.match(manifest.headers.get("content-type") ?? "", /application\/manifest\+json/);
  assert.match((await get("/sw.js")).headers.get("content-type") ?? "", /javascript/);
  assert.equal(await (await get("/healthz")).text(), "ok");
});

test("anyone may see which version it runs, and nothing else", async () => {
  const live = createApp({ ...cfg, version: "0.4.15-63-gc03ec057" }, client, fakeApi);
  calls.length = 0;
  const said = await live.request("/version");
  assert.equal(said.status, 200);
  assert.equal(said.headers.get("cache-control"), "no-store");
  // As it is, to the letter: scripts/live.sh compares it.
  assert.equal(await said.text(), '{"version":"0.4.15-63-gc03ec057"}');
  assert.equal(calls.length, 0, "nobody is asked who it is");
  assert.equal(load({}).version, "dev", "one that wasn't built at a commit doesn't claim one");
});

test("/pricing goes to where services are offered, when this console has such a link", async () => {
  const services = "https://services.example/uzcode/";
  const linked = createApp({ ...cfg, servicesUrl: services }, client, fakeApi);
  for (const cookie of ["", "uz_session=over"]) {
    const old = await linked.request("/pricing?from=mail", { headers: { cookie } });
    assert.equal(old.status, 302);
    assert.equal(old.headers.get("location"), services);
  }
  assert.match(await (await linked.request("/")).text(), /<meta name="uz-services" content="https:\/\/services.example\/uzcode\/" \/>/);

  const without = await get("/pricing");
  assert.equal(without.status, 404);
  assert.match(await without.text(), /not found, prerendered/);
  assert.doesNotMatch(await (await get("/")).text(), /uz-services/);
});

test("/privacy is our notice, or goes to the owner's", async () => {
  assert.equal((await get("/privacy")).status, 200);
  const theirs = "https://acme.example/privacy";
  const own = createApp({ ...cfg, links: { ...cfg.links, privacy: theirs } }, client, fakeApi);
  const gone = await own.request("/privacy");
  assert.equal(gone.status, 302);
  assert.equal(gone.headers.get("location"), theirs);
});

test("the account is for the logged in, the login for the others", async () => {
  calls.length = 0;
  const visitor = await get("/account");
  assert.equal(visitor.status, 302);
  assert.equal(visitor.headers.get("location"), "/login?next=/account");
  assert.equal(calls.length, 0, "no session cookie, no need to ask");

  const expired = await get("/account", "uz_session=old");
  assert.equal(expired.headers.get("location"), "/login?next=/account");
  assert.equal(calls.length, 1, "asked the API inside the cluster");
  assert.equal(new Headers(calls[0]!.init?.headers).get("cookie"), "uz_session=old");

  assert.equal((await get("/account", "uz_session=good")).status, 200);
  assert.equal((await get("/hosts")).headers.get("location"), "/login?next=/hosts");
  assert.equal((await get("/hosts", "uz_session=good")).status, 200);
  assert.equal((await get("/groups")).headers.get("location"), "/login?next=/groups");
  assert.equal((await get("/groups", "uz_session=good")).status, 200);
  assert.equal((await get("/work?wp=WP-1")).headers.get("location"), "/login?next=/work%3Fwp%3DWP-1");
  assert.equal((await get("/work", "uz_session=good")).status, 200);
  assert.equal((await get("/workspaces")).headers.get("location"), "/login?next=/workspaces");
  assert.equal(
    (await get("/workspaces?host=h&ws=dev")).headers.get("location"),
    "/login?next=/workspaces%3Fhost%3Dh%26ws%3Ddev",
    "back to the same shell after logging in",
  );
  const moved = await get("/shell?host=h&ws=dev");
  assert.equal(moved.status, 301);
  assert.equal(moved.headers.get("location"), "/workspaces?host=h&ws=dev", "old shell links still open their shells");
  const member = await get("/login", "uz_session=good");
  assert.equal(member.status, 302);
  assert.equal(member.headers.get("location"), "/account");
  // Logged in already: on to where the login was for, when it's here.
  assert.equal((await get("/login?next=%2Fhosts", "uz_session=good")).headers.get("location"), "/hosts");
  for (const elsewhere of ["https://evil.example/", "//evil.example", "http://api.test/oauth/authorize?x"]) {
    const sent = await get(`/login?next=${encodeURIComponent(elsewhere)}`, "uz_session=good");
    assert.equal(sent.headers.get("location"), "/account", elsewhere);
  }
  assert.equal((await get("/access?missing=login.forgejo")).status, 200, "the access page is for anyone");
  // Everyone else logs in, signs up and resets at IAM, through the API.
  const login = await get("/login?next=%2Fhosts");
  assert.equal(login.status, 302);
  assert.equal(login.headers.get("location"), "http://api.test/auth/login?next=%2Fhosts");
  assert.equal((await get("/signup")).headers.get("location"), "http://api.test/auth/login?next=%2Faccount&signup=1");
  assert.equal((await get("/forgot")).headers.get("location"), "http://api.test/auth/login?next=%2Faccount");
  const away = await get(`/login?next=${encodeURIComponent("https://evil.example/")}`);
  assert.equal(away.headers.get("location"), "http://api.test/auth/login?next=%2Faccount", "never elsewhere");
});

test("in the trial and waived, every page opens; once it's over, only the account", async () => {
  for (const who of ["uz_session=good", "uz_session=waived"]) {
    for (const path of ["/account", "/hosts", "/groups", "/workspaces", "/docs"]) {
      assert.equal((await get(path, who)).status, 200, `${who} ${path}`);
    }
  }
  const over = "uz_session=over";
  for (const path of ["/hosts", "/groups", "/workspaces", "/workspaces?host=h&ws=dev"]) {
    const res = await get(path, over);
    assert.equal(res.status, 302, path);
    assert.equal(res.headers.get("location"), "/account?upgrade=1", `${path} sends to the upgrade`);
  }
  for (const path of ["/account", "/account?upgrade=1", "/docs", "/access?missing=hosts.list", "/"]) {
    assert.equal((await get(path, over)).status, 200, `${path} is still open`);
  }
  assert.equal((await get("/login", over)).headers.get("location"), "/account", "still logged in");
});

test("an API from before memberships locks nothing", async () => {
  const old: Fetch = async () => json({ user: { email: "ada@example.com" }, billing: false, subscription: null, subscribed: false });
  const oldApp = createApp(cfg, client, old);
  assert.equal((await oldApp.request("/hosts", { headers: { cookie: "uz_session=x" } })).status, 200);
});

test("only the shells' page may run WebAssembly and inline styles", async () => {
  const csp = async (path: string) => (await get(path, "uz_session=good")).headers.get("content-security-policy") ?? "";
  const shell = await csp("/workspaces?host=h&ws=dev");
  assert.match(shell, /script-src 'self' 'wasm-unsafe-eval'/);
  assert.match(shell, /style-src 'self' 'unsafe-inline'/);
  assert.match(shell, /connect-src 'self' http:\/\/api.test ws:\/\/api.test/);
  for (const path of ["/", "/account", "/hosts"]) {
    const strict = await csp(path);
    assert.doesNotMatch(strict, /wasm-unsafe-eval|unsafe-inline/, path);
    // Images come from here and the API, which has those of the documents.
    assert.match(strict, /img-src 'self' http:\/\/api.test;/, path);
  }
});

test("when the API is down, nobody is sent anywhere", async () => {
  apiUp = false;
  try {
    assert.equal((await get("/account", "uz_session=good")).status, 200);
    assert.equal((await get("/login", "uz_session=good")).status, 200);
  } finally {
    apiUp = true;
  }
});

test("Stripe's webhook isn't here: paying is IAM's", async () => {
  const res = await app.request("/stripe/webhook", { method: "POST", body: "{}" });
  assert.notEqual(res.status, 200);
});
