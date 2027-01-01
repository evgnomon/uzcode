// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

import { test } from "node:test";
import { fromB64, toB64 } from "../src/lib/passkeys.js";
import assert from "node:assert/strict";
import { withSettings } from "../server/app.js";
import { load } from "../server/config.js";
import { safeNext } from "../src/lib/safe-next.js";
import { accountUrl, loginUrl, membershipUrl } from "../src/lib/login.js";
import { accessAsk, accessNeeded } from "../src/lib/access.js";
import {
  ago,
  cityLabel,
  clusterAsked,
  duration,
  freeHostName,
  hostHealth,
  hostSizes,
  hostsPath,
  installCommand,
  isHostName,
  kubeState,
  pageRange,
  sizeLabel,
  type Host,
  type ServerType,
} from "../src/lib/hosts.js";
import { documentHref, documentVersion, filePath, bytesText, headingIds, targetOf } from "../src/lib/document.js";
import { filter, opensPalette, score } from "../src/lib/palette.js";
import { presetPermissions } from "../src/lib/api-keys.js";
import { amounts, dayText, parseTime, parseTokens, typedTime, typedTokens, usedText } from "../src/lib/work-budget.js";
import { counted, percent, shortModel, spell, tokens, took } from "../src/lib/work-stats.js";
import { OURS } from "../src/lib/links.js";
import { staffUrl } from "../src/lib/staff.js";
import {
  columns,
  droppedAt,
  eventText,
  lastOf,
  linkHref,
  linkLabel,
  linkText,
  moves,
  movesTo,
  packageKey,
  heldOf,
  parseNeeds,
  reorder,
  sha256,
  textPieces,
  WORK_STATES,
  boardFilter,
  byProject,
  filterHref,
  ofProject,
  OPEN_STATES,
  projectOptions,
  proposedParts,
  unapprovable,
  words,
  lifeText,
  workerOf,
  workHref,
  type WorkEvent,
  type WorkPackage,
} from "../src/lib/work.js";
import { daysLeft, locked, lockedPage, trialNote, UPGRADE, type Membership } from "../src/lib/membership.js";
import { clusterCost, decisionsOf, liveNodes, money, monthName, nodeLook, rotatePath, sizeText } from "../src/lib/groups.js";
import {
  ADMIN,
  adminShellHref,
  closePath,
  defaultUser,
  isAdmin,
  noAdminShell,
  endedWith,
  freeName,
  makePath,
  noClose,
  noMake,
  noShell,
  powerPath,
  validName,
  validUser,
  shellHref,
  shellName,
  shellsHref,
  shellsIn,
  shellSocketUrl,
  paneAfter,
  paneKey,
  paneKeyLabel,
  tabLife,
  ticketPath,
  type Workspace,
} from "../src/lib/workspaces.js";
import { answered } from "../src/lib/answer.js";
import { blocks } from "../src/lib/markdown.js";
import { readFileSync } from "node:fs";

test("the privacy notice's Markdown comes out as headings, paragraphs and lists", () => {
  const md = "<!--\nnote\n-->\n# Title\n\nSee **us** at `/x`,\nhttps://www.imy.se.\n\n- one\n  goes on\n- two\n";
  assert.deepEqual(blocks(md), [
    { kind: "heading", level: 1, spans: [{ kind: "text", text: "Title" }] },
    {
      kind: "paragraph",
      spans: [
        { kind: "text", text: "See " },
        { kind: "bold", text: "us" },
        { kind: "text", text: " at " },
        { kind: "code", text: "/x" },
        { kind: "text", text: ", " },
        { kind: "link", text: "https://www.imy.se" },
        { kind: "text", text: "." },
      ],
    },
    { kind: "list", items: [[{ kind: "text", text: "one goes on" }], [{ kind: "text", text: "two" }]] },
  ]);
});

// GDPR art. 13: the notice names the controller and how to reach it, and
// says since when it holds: a gap left in it fails here.
test("the privacy notice has nothing left to fill in", () => {
  const notice = readFileSync(new URL("../../src/privacy-notice.md", import.meta.url), "utf8");
  assert.doesNotMatch(notice, /fill in/i);
});

test("a shell splits on Ghostty's keys and leaves Ctrl+D to the shell", () => {
  const k = (code: string, mods: { ctrl?: boolean; shift?: boolean; alt?: boolean; meta?: boolean } = {}) => ({
    code,
    ctrlKey: Boolean(mods.ctrl),
    shiftKey: Boolean(mods.shift),
    altKey: Boolean(mods.alt),
    metaKey: Boolean(mods.meta),
  });
  assert.equal(paneKey(k("KeyD", { ctrl: true }), false), null, "Ctrl+D is end of input");
  assert.equal(paneKey(k("KeyO", { ctrl: true, shift: true }), false), "split-right");
  assert.equal(paneKey(k("KeyE", { ctrl: true, shift: true }), false), "split-down");
  assert.equal(paneKey(k("BracketRight", { ctrl: true, shift: true }), false), "next");
  assert.equal(paneKey(k("BracketLeft", { ctrl: true, shift: true }), false), "previous");
  assert.equal(paneKey(k("KeyO", { ctrl: true }), false), null, "Ctrl+O is the shell's");
  assert.equal(paneKey(k("KeyO", { ctrl: true, shift: true, alt: true }), false), null);
  assert.equal(paneKey(k("KeyD", { meta: true }), true), "split-right");
  assert.equal(paneKey(k("KeyD", { meta: true, shift: true }), true), "split-down");
  assert.equal(paneKey(k("BracketRight", { meta: true }), true), "next");
  assert.equal(paneKey(k("KeyD", { ctrl: true }), true), null, "Ctrl+D on a Mac is the shell's too");
  assert.equal(paneKeyLabel("split-right", false), "Ctrl+Shift+O");
  assert.equal(paneKeyLabel("split-down", true), "Cmd+Shift+D");
});

test("panes go round, and a tab is as alive as its liveliest pane", () => {
  assert.equal(paneAfter([1, 2, 3], 3, 1), 1);
  assert.equal(paneAfter([1, 2, 3], 1, -1), 3);
  assert.equal(paneAfter([1, 2, 3], null, 1), 1);
  assert.equal(paneAfter([], 1, 1), null);
  const over = (clean: boolean) => ({ phase: "over" as const, why: clean ? "exited" : "dropped", clean });
  assert.equal(tabLife([]), null);
  assert.deepEqual(tabLife([over(false), { phase: "open" }]), { phase: "open" });
  assert.deepEqual(tabLife([over(false), { phase: "opening" }]), { phase: "opening" });
  assert.deepEqual(tabLife([over(true), over(false)]), { phase: "over", why: "exited", clean: false });
  assert.deepEqual(tabLife([over(true)]), { phase: "over", why: "exited", clean: true });
});

test("a login only sends you somewhere on this site", () => {
  assert.equal(safeNext("/docs"), "/docs");
  assert.equal(safeNext("//evil.example"), "/account");
  assert.equal(safeNext("/\\evil.example"), "/account");
  assert.equal(safeNext("https://evil.example"), "/account");
  assert.equal(safeNext(undefined), "/account");
  assert.equal(safeNext("https://api.uzcode.ai/oauth/authorize?client_id=forgejo"), "/account");
  // The API's login, which goes on to IAM and back to a page here.
  assert.equal(loginUrl("https://api.uzcode.ai", "/hosts?x=1"), "https://api.uzcode.ai/auth/login?next=%2Fhosts%3Fx%3D1");
  assert.equal(loginUrl("https://api.uzcode.ai", null, true), "https://api.uzcode.ai/auth/login?next=%2Faccount&signup=1");
  assert.equal(loginUrl("https://api.uzcode.ai", "https://evil.example"), "https://api.uzcode.ai/auth/login?next=%2Faccount");
  assert.equal(membershipUrl("https://api.uzcode.ai", "/account"), "https://api.uzcode.ai/auth/membership?next=%2Faccount");
  assert.equal(membershipUrl("https://api.uzcode.ai", "//evil.example"), "https://api.uzcode.ai/auth/membership?next=%2Faccount");
  assert.equal(accountUrl("https://api.uzcode.ai"), "https://api.uzcode.ai/auth/account");
  assert.equal(accountUrl("https://api.uzcode.ai", "delete"), "https://api.uzcode.ai/auth/account?page=delete");
});

test("the API is where the settings say, inside the cluster too", () => {
  const local = load({});
  assert.equal(local.apiUrl, "http://localhost:8000");
  assert.equal(local.apiInternalUrl, "http://localhost:8000");
  const live = load({ PUBLIC_URL: "https://uzcode.ai/", API_URL: "https://api.uzcode.ai/", API_INTERNAL_URL: "http://api:8000" });
  assert.equal(live.publicUrl, "https://uzcode.ai");
  assert.equal(live.apiUrl, "https://api.uzcode.ai");
  assert.equal(live.apiInternalUrl, "http://api:8000");
});

test("the link to services is an http(s) address, or there's none", (t) => {
  assert.equal(load({}).servicesUrl, null);
  assert.equal(load({ SERVICES_URL: " " }).servicesUrl, null);
  assert.equal(load({ SERVICES_URL: "https://clusterlean.com/uzcode/" }).servicesUrl, "https://clusterlean.com/uzcode/");
  const said = t.mock.method(console, "error", () => {});
  assert.equal(load({ SERVICES_URL: "javascript:alert(1)" }).servicesUrl, null);
  assert.equal(load({ SERVICES_URL: "clusterlean.com" }).servicesUrl, null);
  assert.equal(said.mock.callCount(), 2, "and it says it left them out");
});

test("a page carries the API's address, and the services' when there is one", () => {
  const page = "<html><head><title>x</title></head></html>";
  const html = withSettings(page, { apiUrl: 'https://api.uzcode.ai/"x', servicesUrl: null, links: OURS });
  assert.match(html, /<head>\s*<meta name="uz-api" content="https:\/\/api.uzcode.ai\/&quot;x" \/>/);
  assert.doesNotMatch(html, /uz-services/);
  const linked = withSettings(page, { apiUrl: "https://api.uzcode.ai", servicesUrl: "https://services.example/?a=$&b", links: OURS });
  assert.match(linked, /<meta name="uz-services" content="https:\/\/services.example\/\?a=\$&amp;b" \/>/);
});

test("the links out are ours, until whoever runs the console sets their own", (t) => {
  const own = (env: Record<string, string>) => load({ PUBLIC_URL: "https://uz.acme.example", ...env }).links;
  assert.deepEqual(own({}), OURS);
  assert.deepEqual(own({ FORGE_URL: "", REPO_URL: " ", PRIVACY_URL: "" }), OURS);
  assert.deepEqual(own({ FORGE_URL: "https://git.acme.example/", REPO_URL: "https://code.acme.example/it/uz/", PRIVACY_URL: "https://acme.example/privacy/" }), {
    forge: "https://git.acme.example",
    repo: "https://code.acme.example/it/uz",
    privacy: "https://acme.example/privacy/",
  });
  // The forge goes with the repository, one under a path too.
  assert.equal(own({ REPO_URL: "https://acme.example/git/it/uz" }).forge, "https://acme.example/git");
  assert.equal(own({ FORGE_URL: "https://git.acme.example" }).repo, OURS.repo);
  // This console's own page isn't somewhere else: /privacy would go round in circles.
  assert.equal(own({ PRIVACY_URL: "https://uz.acme.example/privacy/" }).privacy, OURS.privacy);
  const said = t.mock.method(console, "error", () => {});
  assert.deepEqual(own({ FORGE_URL: "git.acme.example", REPO_URL: "https://acme.example/uz", PRIVACY_URL: "javascript:alert(1)" }), OURS);
  assert.equal(said.mock.callCount(), 3, "and it says it left them out");
});

test("a page rendered ahead of time has the owner's links", () => {
  const page =
    '<html><head><title>x</title></head><a href="/privacy">Privacy</a><a href="https://git.clusterlean.com/uzcode/uzcode">Source on git.clusterlean.com</a>' +
    '<a href="https://git.clusterlean.com/uzcode/uzcode/src/branch/master/docs">on git.clusterlean.com</a><p>/privacy</p></html>';
  const ours = withSettings(page, { apiUrl: "http://a", servicesUrl: null, links: OURS });
  assert.equal(ours, page.replace("<head>", '<head>\n    <meta name="uz-api" content="http://a" />'), "with nothing set it's as it was");
  // A name with ours in it is replaced once.
  const links = { forge: "https://my.git.clusterlean.com.example", repo: "https://my.git.clusterlean.com.example/it/uz", privacy: "https://acme.example/?a=$&b" };
  const html = withSettings(page, { apiUrl: "http://a", servicesUrl: null, links });
  for (const part of [
    '<meta name="uz-forge" content="https://my.git.clusterlean.com.example" />',
    '<meta name="uz-repo" content="https://my.git.clusterlean.com.example/it/uz" />',
    '<meta name="uz-privacy" content="https://acme.example/?a=$&amp;b" />',
    '<a href="https://acme.example/?a=$&amp;b">Privacy</a>',
    '<a href="https://my.git.clusterlean.com.example/it/uz">Source on my.git.clusterlean.com.example</a>',
    '<a href="https://my.git.clusterlean.com.example/it/uz/src/branch/master/docs">on my.git.clusterlean.com.example</a><p>/privacy</p>',
  ])
    assert.ok(html.includes(part), `${part}: ${html}`);
});

test("a page of hosts is asked for with only what differs from the defaults", () => {
  assert.equal(hostsPath({ search: "", filter: "all", sort: "name", offset: 0, limit: 50 }), "/hosts?limit=50");
  assert.equal(
    hostsPath({ search: " web 1 ", filter: "offline", sort: "quiet", offset: 100, limit: 50 }),
    "/hosts?q=web+1&state=offline&sort=quiet&offset=100&limit=50",
  );
});

test("a host is added with one command pasted on it", () => {
  assert.equal(
    installCommand("https://api.uzcode.ai/", "00a1.Zx_9-q"),
    "curl -fsSL https://api.uzcode.ai/hosts/install | sh -s 00a1.Zx_9-q",
  );
});

test("a new host is offered in the smallest size first, and named like no other", () => {
  const t = (type: string, provider: string, cpu: number, memory_gb: number, architecture: string | null = "x86", cities = ["fsn"]): ServerType => ({
    type,
    provider,
    architecture,
    cpu,
    memory_gb,
    disk_gb: 40,
    cities,
  });
  const types = [t("x4", "hetzner", 8, 16), t("x2", "hetzner", 2, 4, "arm"), t("x1", "hetzner", 2, 4), t("u1", "upcloud", 1, 1), t("x9", "hetzner", 1, 2, "x86", [])];
  assert.deepEqual(
    hostSizes(types, "hetzner").map((x) => x.type),
    ["x1", "x2", "x4"],
  );
  assert.equal(sizeLabel(types[1]!), "2 vCPU · 4 GB · 40 GB disk · Arm");
  assert.equal(sizeLabel(types[2]!), "2 vCPU · 4 GB · 40 GB disk");
  assert.equal(cityLabel("fsn"), "Falkenstein");
  assert.equal(cityLabel("xyz"), "XYZ");
  assert.equal(freeHostName([]), "host-1");
  assert.equal(freeHostName(["host-1", "host-2", "web"]), "host-3");
  assert.ok(isHostName("box-1"));
  for (const bad of ["", "-a", "a-", "Box", "a_b", "a.b", "x".repeat(64)]) assert.ok(!isHostName(bad), bad);
});

test("hosts read as online, failing or offline, with times people say", () => {
  const host = { online: true, failing: false } as Host;
  assert.equal(hostHealth(host), "online");
  assert.equal(hostHealth({ ...host, failing: true }), "failing");
  assert.equal(hostHealth({ ...host, online: false, failing: false }), "offline");

  assert.equal(ago(1000, 1010), "just now");
  assert.equal(ago(1000, 1000 + 4 * 60), "4 min ago");
  assert.equal(ago(1000, 1000 + 3 * 3600 + 5), "3 h ago");
  assert.equal(ago(1000, 1000 + 2 * 86400), "2 d ago");
  assert.equal(duration(300), "5 min");
  assert.equal(duration(3 * 3600 + 20 * 60), "3 h 20 min");
  assert.equal(duration(12 * 86400 + 4 * 3600), "12 d 4 h");
  assert.equal(pageRange(0, 50, 1000), "1–50 of 1,000");
  assert.equal(pageRange(950, 50, 1000), "951–1,000 of 1,000");
  assert.equal(pageRange(0, 0, 0), "none");
});

test("a host asked to run workspaces says how its Kubernetes comes up", () => {
  assert.equal(kubeState({ cluster: null, modules: [{ name: "kube", status: "ok" }] }), null);
  assert.equal(kubeState({ cluster: "single", modules: [] })?.state, "coming");
  assert.equal(kubeState({ cluster: "single", modules: [{ name: "kube", status: "off" }] })?.state, "coming");
  const trouble = kubeState({ cluster: "single", modules: [{ name: "kube", status: "error", detail: "the k3s installer failed" }] });
  assert.equal(trouble?.state, "trouble");
  assert.match(trouble?.detail ?? "", /the k3s installer failed/);
  assert.equal(kubeState({ cluster: "single", modules: [{ name: "kube", status: "ok" }] })?.state, "up");
  assert.deepEqual(clusterAsked(true), { cluster: "single" });
  assert.deepEqual(clusterAsked(false), {});
});

test("an admin shell on a bastion is a shell like any other, with a ticket of its own", () => {
  assert.equal(adminShellHref("b-1"), "/workspaces?host=b-1&ws=%40admin");
  assert.deepEqual(shellsIn(new URLSearchParams(adminShellHref("b-1").split("?")[1])).shells, [{ host: "b-1", ws: ADMIN }]);
  assert.equal(ticketPath("b-1", ADMIN), "/hosts/b-1/shell");
  assert.ok(isAdmin({ ws: ADMIN }));
  assert.ok(!isAdmin({ ws: "admin" }), "a workspace called admin is a workspace");
  const b = { host_id: "b-1", host_name: "bastion", online: true, connected: true, last_seen_at: 0 };
  assert.equal(noAdminShell(b), null);
  assert.match(noAdminShell({ ...b, connected: false }) ?? "", /connects again by itself/);
  assert.doesNotMatch(noAdminShell({ ...b, connected: false }) ?? "", /\buz\b/, "no `uz` to run");
  assert.match(noAdminShell({ ...b, online: false }) ?? "", /gone quiet/);
});

test("a shell is a page of its own, paid for with a ticket", () => {
  const w: Workspace = {
    name: "dev",
    state: "running",
    user: "ada",
    image: "base",
    host_id: "h-1",
    host_name: "ctl-1",
    cluster_id: "k1",
    online: true,
    connected: true,
    last_seen_at: 0,
  };
  assert.equal(shellHref(w), "/workspaces?host=h-1&ws=dev");
  assert.equal(ticketPath("h-1", "dev"), "/workspaces/h-1/dev/shell");
  assert.equal(shellSocketUrl("https://api.uzcode.ai", "a.b-c_d"), "wss://api.uzcode.ai/workspaces/shell?ticket=a.b-c_d");
  assert.equal(shellSocketUrl("http://localhost:8000", "t"), "ws://localhost:8000/workspaces/shell?ticket=t");
  // An admin shell's carries its passkey's assertion (#152).
  assert.equal(shellSocketUrl("http://localhost:8000", "t", "eyJh"), "ws://localhost:8000/workspaces/shell?ticket=t&assertion=eyJh");
  assert.equal(noShell(w), null);
  // Stopped, it says to start it, which the page's Start button does: no `uz` in it.
  assert.equal(noShell({ ...w, state: "stopped" }), "Stopped. Start it for a shell.");
  assert.match(noShell({ ...w, state: "starting" }) ?? "", /Starting on ctl-1/);
  // Not connected, it points at the install command on Hosts, not at `uz`.
  assert.match(noShell({ ...w, connected: false }) ?? "", /ctl-1 .*the command on Hosts/);
  assert.doesNotMatch(noShell({ ...w, connected: false }) ?? "", /\buz /);
  assert.match(noShell({ ...w, online: false, connected: false }) ?? "", /gone quiet/);
  assert.equal(endedWith(0), "The shell exited.");
  assert.equal(endedWith(130), "The shell exited with status 130.");
  // A stopped one closes too, while its host is connected.
  assert.equal(closePath("h-1", "dev"), "/workspaces/h-1/dev");
  assert.equal(closePath("h-1", "dev", true), "/workspaces/h-1/dev?purge=true");
  assert.equal(noClose({ ...w, state: "stopped" }), null);
  assert.match(noClose({ ...w, connected: false }) ?? "", /isn't connected/);
  assert.match(noClose({ ...w, online: false, connected: false }) ?? "", /gone quiet/);
});

test("a workspace is made, stopped and started from the page", () => {
  assert.equal(makePath("h-1", "dev"), "/workspaces/h-1/dev");
  assert.equal(powerPath("h-1", "dev", "stop"), "/workspaces/h-1/dev/stop");
  assert.equal(powerPath("h-1", "dev", "start"), "/workspaces/h-1/dev/start");
  assert.ok(validName("dev-2"));
  for (const bad of ["", "Dev", "-a", "a-", "a_b", "a".repeat(51)]) assert.ok(!validName(bad), bad);
  assert.ok(validUser("_ci"));
  for (const bad of ["", "root", "Ada", "1a", "a.b", "a".repeat(33)]) assert.ok(!validUser(bad), bad);
  assert.equal(defaultUser({ username: "Ada", email: "x@y.z" }), "ada");
  assert.equal(defaultUser({ username: null, email: "hamed.g+1@example.com" }), "hamedg1");
  assert.equal(defaultUser({ username: null, email: "42@example.com" }), "dev");
  assert.equal(defaultUser({ username: "root", email: "root@example.com" }), "dev");
  assert.equal(defaultUser(null), "dev");
  const list = [
    { name: "dev", cluster_id: "k1" },
    { name: "dev-2", cluster_id: "k1" },
    { name: "dev", cluster_id: "k2" },
  ];
  assert.equal(freeName(list, "k1"), "dev-3");
  assert.equal(freeName(list, "k3"), "dev");
  const c = { cluster_id: "k1", host_id: "h-1", host_name: "ctl-1", online: true, connected: true, last_seen_at: 0 };
  assert.equal(noMake(c), null);
  assert.match(noMake({ ...c, connected: false }) ?? "", /isn't connected/);
  assert.match(noMake({ ...c, online: false, connected: false }) ?? "", /gone quiet/);
});

test("the shells page's address names its shells, the old one-shell address too", () => {
  const q = (s: string) => new URLSearchParams(s);
  assert.deepEqual(shellsIn(q("host=h-1&ws=dev")), { shells: [{ host: "h-1", ws: "dev" }], at: 0 });
  const two = [
    { host: "h-1", ws: "dev" },
    { host: "h-2", ws: "api" },
  ];
  assert.equal(shellsHref(two, 1), "/workspaces?host=h-1&ws=dev&host=h-2&ws=api&at=1");
  assert.equal(shellsHref(two, 0), "/workspaces?host=h-1&ws=dev&host=h-2&ws=api");
  assert.deepEqual(shellsIn(q("host=h-1&ws=dev&host=h-2&ws=api&at=1")), { shells: two, at: 1 });
  assert.equal(shellsIn(q("host=h-1&ws=dev&at=7")).at, 0, "an `at` past the end is the first");
  assert.deepEqual(shellsIn(q("host=h-1")).shells, [], "a host without a workspace is no shell");
  assert.equal(shellsHref([], 0), "/workspaces");
});

test("a shell keeps the name you gave it in the address", () => {
  const q = (s: string) => new URLSearchParams(s);
  const named = [
    { host: "h-1", ws: "dev" },
    { host: "h-1", ws: "dev", name: "logs" },
  ];
  const href = shellsHref(named, 1);
  assert.equal(href, "/workspaces?host=h-1&ws=dev&name=&host=h-1&ws=dev&name=logs&at=1");
  assert.deepEqual(shellsIn(q(href.slice("/workspaces?".length))), { shells: named, at: 1 });
  assert.deepEqual(shellsIn(q("host=h-1&ws=dev&name=%20%20")).shells, [{ host: "h-1", ws: "dev" }], "a blank name is none");
  assert.equal(shellName("  build  "), "build");
  assert.equal(shellName(""), undefined);
  assert.equal(shellName("x".repeat(100))?.length, 64);
});

test("the palette finds a page by the letters you type", () => {
  const pages = [{ label: "Home" }, { label: "Hosts" }, { label: "Workspaces", keywords: "shells terminal" }, { label: "Account" }];
  const labels = (q: string) => filter(pages, q).map((p) => p.label);
  assert.deepEqual(labels(""), ["Home", "Hosts", "Workspaces", "Account"], "nothing typed is everything, in order");
  assert.deepEqual(labels("ho"), ["Home", "Hosts"]);
  assert.deepEqual(labels("wsp"), ["Workspaces"], "letters in order, with gaps");
  assert.deepEqual(labels("count"), ["Account"], "inside the name");
  assert.deepEqual(labels("shell"), ["Workspaces"], "by its other words");
  assert.deepEqual(labels("os"), ["Hosts", "Workspaces"], "whole before in pieces");
  assert.deepEqual(labels("zz"), []);
  assert.equal(score("Hosts", "H O"), 0, "spaces and case don't matter");
  const key = { ctrlKey: true, metaKey: false, shiftKey: true, altKey: false };
  assert.ok(opensPalette({ ...key, key: "P" }));
  assert.ok(opensPalette({ ...key, ctrlKey: false, metaKey: true, key: "p" }), "Cmd on a Mac");
  assert.ok(!opensPalette({ ...key, shiftKey: false, key: "p" }), "Ctrl+P is the browser's print");
});

test("a group says its size, its nodes' states and its cost", () => {
  assert.equal(sizeText({ size: 3 }), "3");
  assert.equal(sizeText({ min: 1, max: 3 }), "1–3");
  assert.equal(sizeText({}), "—");
  const node = (name: string, state: string) => ({ name, state, provider: "hetzner", location: "fsn1", server_type: "cx23", up_to_date: true });
  const nodes = [node("a", "ready"), node("b", "creating"), node("c", "draining"), node("d", "cordoned")];
  assert.equal(liveNodes({ nodes }), 2, "one coming and one going don't count");
  assert.deepEqual(nodeLook({ state: "creating" }), { state: "reconciling", label: "Creating" });
  assert.equal(nodeLook({ state: "not ready" }).state, "failed");
  assert.equal(nodeLook({ state: "cordoned" }).state, "drift");
  assert.equal(nodeLook({ state: "running" }).state, "settled", "a bastion's server");
  assert.equal(money(0.0123), "€0.012");
  assert.equal(money(12.5), "€12.50");
  assert.equal(monthName("2026-12"), "December 2026");
  const groups = [
    { name: "ci", hourly: 0.02, month_cost: 3 },
    { name: "w", hourly: 0.01, month_cost: 1.5 },
  ];
  assert.deepEqual(clusterCost({ groups: groups as never }), { hourly: 0.03, month: 4.5 });
  const events = [
    { at: 2, type: "Normal", reason: "NodeCreated", group: "ci", message: "made ci-x" },
    { at: 1, type: "Warning", reason: "ApiNotReady", message: "x" },
  ];
  assert.deepEqual(decisionsOf({ events }, "ci").map((d) => d.at), [2]);
  assert.deepEqual(decisionsOf({ events }, "").map((d) => d.reason), ["ApiNotReady"]);
  assert.equal(rotatePath("h 1", "ci"), "/groups/h%201/ci/rotate");
});

test("a key's presets give what the account has, no more", () => {
  const have = ["api_keys.manage", "hosts.enroll", "hosts.list"];
  assert.deepEqual(presetPermissions("register", have, []), ["hosts.enroll"]);
  assert.deepEqual(presetPermissions("register", ["hosts.list"], []), []);
  assert.deepEqual(presetPermissions("agent", have, []), have);
  assert.deepEqual(presetPermissions("pick", have, ["hosts.list", "catalog.sync"]), ["hosts.list"]);
});

test("the access page says what's missing, and nothing else", () => {
  const page = (q: string) => accessNeeded(new URLSearchParams(q));
  const forgejo = page("missing=login.forgejo&site=git.clusterlean.com");
  assert.equal(forgejo.missing, "login.forgejo");
  assert.equal(forgejo.site, "git.clusterlean.com");
  assert.match(forgejo.way, /staff access, not with a membership/);
  assert.match(page("missing=hosts.list").way, /membership/);
  assert.deepEqual(page("missing=<b>hi</b>&site=evil.example/x"), { missing: "", site: "", way: page("").way });
  const ask = accessAsk("login.forgejo", "git.clusterlean.com", "ada@example.com");
  assert.match(ask, /^subject=Access%3A%20login.forgejo%20for%20git.clusterlean.com&body=/);
  assert.doesNotMatch(ask, /\+/);
  assert.match(decodeURIComponent(ask), /My account is ada@example.com\./);
});

test("the trial shows its days left; paid, waived and over show no bar", () => {
  const now = new Date("2026-12-22T12:00:00Z");
  const trial = (until: string): Membership => ({ state: "trial", until });
  assert.equal(daysLeft("2026-12-29T12:00:00Z", now), 7, "a new account's 7 days");
  assert.equal(daysLeft("2026-12-29T11:00:00Z", now), 7, "part of a day counts as one");
  assert.equal(daysLeft("2026-12-22T11:00:00Z", now), 0, "nothing left once it's past");
  assert.equal(daysLeft("not a date", now), 0);
  assert.match(trialNote(trial("2026-12-29T12:00:00Z"), now)!, /^7 days left in your trial\. .*stop when it does; your hosts keep running\.$/);
  assert.match(trialNote(trial("2026-12-23T00:00:00Z"), now)!, /^Less than a day left/);
  assert.equal(trialNote({ state: "paid", until: "2027-01-22T00:00:00Z" }, now), null);
  assert.equal(trialNote({ state: "waived", until: null }, now), null, "Hamed sees no bar");
  assert.equal(trialNote({ state: "none", until: "2026-12-01T00:00:00Z" }, now), null);
  assert.equal(trialNote(null, now), null);
});

test("only an account with no membership is locked, and only out of hosts, groups and workspaces", () => {
  const over: Membership = { state: "none", until: "2026-12-01T00:00:00Z" };
  assert.equal(locked(over), true);
  for (const state of ["trial", "paid", "waived"] as const) assert.equal(locked({ state, until: null }), false, state);
  assert.equal(locked(undefined), false, "an API from before memberships locks nothing");
  for (const path of ["/hosts", "/groups", "/workspaces"]) assert.equal(lockedPage(path, over), true, path);
  for (const path of ["/account", "/docs", "/access", "/"]) assert.equal(lockedPage(path, over), false, path);
  assert.equal(lockedPage("/hosts", { state: "waived", until: null }), false);
  assert.equal(UPGRADE, "/account?upgrade=1");
});

test("what only staff do is on the API's staff port, unless it runs without the edge", () => {
  assert.equal(staffUrl("https://api.uzcode.ai"), "https://api.uzcode.ai:8443");
  assert.equal(staffUrl("https://api.uzcode.ai/"), "https://api.uzcode.ai:8443");
  assert.equal(staffUrl("http://localhost:8000"), "http://localhost:8000");
  assert.equal(staffUrl("https://api.example:9000"), "https://api.example:9000");
});

test("the board by result has each package's parts under it, and the projects as they come", () => {
  const wp = (id: number, part_of: string | null = null, state = "backlog") => ({ id, key: `WP-${id}`, state, part_of }) as WorkPackage;
  const packages = [wp(1), wp(2), wp(3, "WP-1"), wp(4, "WP-3"), wp(5, "WP-9")];
  const project = (key: string | null, keys: string[]) => ({ key, title: "", why: "", packages: keys, closed: false });
  const seen = byProject(packages, [project("P-2", ["WP-5"]), project("P-1", ["WP-4", "WP-1", "WP-2", "WP-3"]), project(null, ["WP-7"])]);
  assert.deepEqual(
    seen.map((g) => [g.project.key, g.rows.map((r) => [r.wp.key, r.depth])]),
    [
      ["P-2", [["WP-5", 0]]],
      ["P-1", [["WP-1", 0], ["WP-3", 1], ["WP-4", 2], ["WP-2", 0]]],
    ],
  );
  assert.deepEqual(proposedParts({ parts: [wp(3, "WP-1", "proposal"), wp(4)] }).map((p) => p.key), ["WP-3"]);
  assert.deepEqual(proposedParts({}), []);
  assert.equal(words("  One two\n\nthree "), 3);
  assert.equal(words(""), 0);
});

test("the board goes by state until asked, by result hides what's done or dropped, and its address keeps what's picked", () => {
  const read = (q: string) => boardFilter(new URLSearchParams(q));
  const open = ["proposal", "backlog", "in_progress", "parked", "review"];
  assert.deepEqual(read(""), { view: "state", states: open, project: null });
  assert.deepEqual(read("view=state&project=P-3"), { view: "state", states: open, project: "P-3" });
  assert.deepEqual(read("view=result"), { view: "result", states: open, project: null });
  assert.deepEqual(read("show=dropped,done,nonsense&project=P-3"), { view: "result", states: ["done", "dropped"], project: "P-3" });
  assert.deepEqual(read("view=result&show=").states, [], "none picked is none shown");
  for (const bad of ["P-0", "WP-1", "P-1x", ""]) assert.equal(read(`project=${bad}`).project, null, bad);
  assert.equal(filterHref({ view: "state", states: OPEN_STATES, project: null }), "/work");
  assert.equal(filterHref({ view: "state", states: ["done"], project: "P-1" }), "/work?project=P-1", "only by result picks states");
  assert.equal(filterHref({ view: "result", states: ["done", "review"], project: "none" }), "/work?view=result&show=review,done&project=none");
  for (const states of [OPEN_STATES, WORK_STATES, [], ["dropped"] as const])
    for (const project of [null, "P-12", "none"])
      assert.deepEqual(read(filterHref({ view: "result", states, project }).split("?")[1] ?? ""), { view: "result", states, project });
  const projects = ["P-1", null, "P-2", null].map((key) => ({ key, title: "", why: "", packages: [], closed: false }));
  assert.deepEqual(ofProject(projects, "P-2").map((p) => p.key), ["P-2"]);
  assert.equal(ofProject(projects, "none").length, 2);
  assert.equal(ofProject(projects, null).length, 4);
});

test("the project picker leaves the projects that have every word typed", () => {
  const project = (key: string | null, title: string, closed = false) => ({ key, title, why: "", packages: [], closed });
  const projects = [project("P-2", "Pages load fast"), project("P-12", "Mail arrives"), project(null, "alone"), project("P-3", "Fast mail", true)];
  const left = (typed: string) => projectOptions(projects, typed).map((o) => o.value);
  assert.deepEqual(left(" "), [null, "P-2", "P-12", "P-3", "none"], "all, as the API orders them");
  assert.deepEqual(left("FAST"), ["P-2", "P-3"]);
  assert.deepEqual(left("mail fa"), ["P-3"], "in any order");
  assert.deepEqual(left("p-12"), ["P-12"]);
  assert.deepEqual(left("no proj"), ["none"]);
  assert.deepEqual(left("nothing such"), []);
  assert.deepEqual(projectOptions([project("P-1", "x")], "").map((o) => o.value), [null, "P-1"], "every package is in one");
});

test("the board's columns go by priority, then age, and a package's moves by permission and state", () => {
  const wp = (id: number, state: WorkPackage["state"], priority: number) => ({ id, key: `WP-${id}`, state, priority }) as WorkPackage;
  const cols = columns([wp(1, "backlog", 0), wp(2, "backlog", 5), wp(3, "proposal", 0), wp(4, "backlog", 5)]);
  assert.deepEqual(cols.backlog.map((p) => p.key), ["WP-2", "WP-4", "WP-1"]);
  assert.deepEqual(cols.proposal.map((p) => p.key), ["WP-3"]);
  assert.deepEqual(cols.done, []);
  const owner = ["work.read", "work.propose", "work.approve", "work.plan", "work.answer", "work.accept"];
  assert.deepEqual(moves("proposal", owner), { approve: true, drop: true, plan: true, answer: false, accept: false, comment: true });
  assert.deepEqual(moves("parked", owner), { approve: false, drop: true, plan: true, answer: true, accept: false, comment: true });
  assert.deepEqual(moves("review", ["work.read", "work.accept"]), { approve: false, drop: false, plan: false, answer: false, accept: true, comment: false });
  assert.deepEqual(moves("done", owner), { approve: false, drop: false, plan: false, answer: false, accept: false, comment: false });
  assert.deepEqual(moves("proposal", ["work.read"]), { approve: false, drop: false, plan: false, answer: false, accept: false, comment: false });
  assert.deepEqual(moves("review", undefined).accept, false);
  assert.equal(packageKey(new URLSearchParams("wp=WP-12")), "WP-12");
  for (const bad of ["wp=12", "wp=WP-0", "wp=WP-1x", "wp=../x", ""]) assert.equal(packageKey(new URLSearchParams(bad)), null, bad);
  assert.equal(workHref("WP-3"), "/work?wp=WP-3");
});

test("a package with no text, or a part with none, can't be approved, and it says which", () => {
  const part = (key: string, state: WorkPackage["state"], body: string) => ({ key, state, body }) as WorkPackage;
  assert.equal(unapprovable({ key: "WP-1", body: "Do it." }), null);
  for (const body of ["", " \n\t"]) assert.match(unapprovable({ key: "WP-1", body })!, /^WP-1 has no text, so it can't be approved/);
  const parts = [part("WP-2", "proposal", "This."), part("WP-3", "proposal", " ")];
  assert.match(unapprovable({ key: "WP-1", body: "Do it.", parts })!, /^WP-3, a part of it, has no text/);
  // One that was approved before doesn't go along.
  assert.equal(unapprovable({ key: "WP-1", body: "Do it.", parts: [part("WP-3", "backlog", "")] }), null);
});

test("a card may be moved where its state and the person's permissions let it", () => {
  const owner = ["work.read", "work.propose", "work.approve", "work.plan", "work.answer", "work.accept"];
  const all = (permissions?: string[]) => Object.fromEntries(WORK_STATES.map((s) => [s, movesTo(s, permissions)]));
  const nowhere = { proposal: {}, backlog: {}, in_progress: {}, parked: {}, review: {}, done: {}, dropped: {} };
  assert.deepEqual(all(owner), {
    proposal: { backlog: "approve", dropped: "drop" },
    backlog: { backlog: "order", dropped: "drop" },
    in_progress: { dropped: "drop" },
    parked: { backlog: "answer", dropped: "drop" },
    review: { backlog: "reopen", done: "accept", dropped: "drop" },
    done: {},
    dropped: {},
  });
  // What drive asked before its turn is answered back to an approval.
  assert.deepEqual(movesTo("parked", owner, true), { proposal: "answer", dropped: "drop" });
  assert.deepEqual(movesTo("parked", ["work.answer"], true), { proposal: "answer" });
  assert.deepEqual(movesTo("parked", ["work.read"], true), {});
  // Each permission alone brings only its own moves.
  const drop = { dropped: "drop" };
  assert.deepEqual(all(["work.approve"]), {
    ...nowhere,
    proposal: { backlog: "approve", ...drop },
    backlog: drop,
    in_progress: drop,
    parked: drop,
    review: drop,
  });
  assert.deepEqual(all(["work.plan"]), { ...nowhere, backlog: { backlog: "order" } });
  assert.deepEqual(all(["work.answer"]), { ...nowhere, parked: { backlog: "answer" } });
  assert.deepEqual(all(["work.accept"]), { ...nowhere, review: { backlog: "reopen", done: "accept" } });
  for (const none of [undefined, [], ["work.read", "work.propose"], ["work.run"]]) assert.deepEqual(all(none), nowhere, String(none));
  // Whatever one holds, nothing goes to the columns that are drive's.
  for (const to of Object.values(all([...owner, "work.run"]))) for (const s of ["proposal", "in_progress", "parked", "review"]) assert.ok(!(s in to), s);
});

test("a card dropped in a gap lands between the cards beside it", () => {
  // Of three, the gaps are 0 (first) to 3 (last); the two beside a card leave it.
  assert.deepEqual([0, 1, 2, 3].map((gap) => droppedAt(1, gap)), [0, 1, 1, 2]);
  assert.deepEqual([0, 1, 2, 3].map((gap) => droppedAt(0, gap)), [0, 0, 1, 2]);
});

test("what a package's text names becomes a link, and the rest stays text", () => {
  const FORGE = OURS.forge;
  const forge = `${FORGE}/uzcode/uzcode`;
  const links = (text: string, repo = "uzcode/uzcode") => {
    const pieces = textPieces(text, repo);
    assert.equal(pieces.map((p) => (typeof p === "string" ? p : p.text)).join(""), text, "nothing is lost or added");
    return pieces.flatMap((p) => (typeof p === "string" ? [] : [[p.text, p.href]]));
  };
  // Each kind.
  assert.deepEqual(textPieces("Do uzcode/uzcode#259: drag", "a/b"), ["Do ", { text: "uzcode/uzcode#259", href: `${forge}/issues/259` }, ": drag"]);
  assert.deepEqual(links("rasanak/some.repo-x#7", "a/b"), [["rasanak/some.repo-x#7", `${FORGE}/rasanak/some.repo-x/issues/7`]]);
  assert.deepEqual(links("at uzcode/uzcode@17e48a25"), [["uzcode/uzcode@17e48a25", `${forge}/commit/17e48a25`]]);
  assert.deepEqual(links("after WP-12"), [["WP-12", "/work?wp=WP-12"]]);
  assert.deepEqual(links("see #12", "idiomatic/idiomatic.rs"), [["#12", `${FORGE}/idiomatic/idiomatic.rs/issues/12`]]);
  assert.deepEqual(links("https://uzcode.ai/work?wp=WP-3#top"), [["https://uzcode.ai/work?wp=WP-3#top", "https://uzcode.ai/work?wp=WP-3#top"]]);
  // As the Links section has them.
  for (const [kind, target] of [["forgejo_issue", "uzcode/uzcode#223"], ["commit", "uzcode/uzcode@17e48a25aabbccdd"], ["package", "WP-4"]] as const)
    assert.deepEqual(links(target), [[target, linkHref({ kind, target, relation: null })]]);
  // Inside punctuation, at both ends and one after another.
  assert.deepEqual(links("(uzcode/uzcode#1), `WP-2`; \"#3\". [uzcode/uzcode@abcdef0]: WP-4's\n#5…").map(([t]) => t), [
    "uzcode/uzcode#1",
    "WP-2",
    "#3",
    "uzcode/uzcode@abcdef0",
    "WP-4",
    "#5",
  ]);
  assert.deepEqual(links("#1,#2/WP-3/WP-4").map(([t]) => t), ["#1", "#2", "WP-3", "WP-4"]);
  const url = (text: string) => links(text).map(([t]) => t);
  assert.deepEqual(url("(at https://uzcode.ai/docs)."), ["https://uzcode.ai/docs"]);
  assert.deepEqual(url("[x](https://a.example/b_(c)), and <http://b.example>!"), ["https://a.example/b_(c)", "http://b.example"]);
  assert.deepEqual(url("`https://a.example/x`, \"https://b.example/?q=1\"?"), ["https://a.example/x", "https://b.example/?q=1"]);
  // What only looks like one.
  for (const none of [
    "",
    "Nothing named here.",
    "# A heading, #0, #x, C#7, #12ab, &#39; and ##3",
    "a/b/c#1, src/lib/work.ts, me@uzcode/uzcode#2",
    "uzcode/uzcode@v1.2.3 uzcode/uzcode@abc uzcode/uzcode#0",
    "WP-0 WP- wp-3 xWP-3 WP-3x A-WP-3",
    "https:// http:/x ftp://x.example",
  ])
    assert.deepEqual(textPieces(none, "uzcode/uzcode"), none ? [none] : [], none);
  assert.deepEqual(links("#12", "not a repo"), [], "a bare #N needs the package's repo");
  assert.deepEqual(textPieces("#12 and WP-3", null), ["#12 and ", { text: "WP-3", href: "/work?wp=WP-3" }], "a package may name none");
  // HTML and script addresses are text; only http(s), the forge and the board are ever linked to.
  for (const bad of [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "javascript:alert(1)",
    "data:text/html,<b>x</b>",
    "[x](javascript:alert(1))",
  ])
    assert.deepEqual(textPieces(bad, "uzcode/uzcode"), [bad]);
  assert.deepEqual(links('<a href="https://a.example/"onclick=x>WP-1</a>'), [
    ["https://a.example/", "https://a.example/"],
    ["WP-1", "/work?wp=WP-1"],
  ]);
  assert.deepEqual(links('https://a.example/"><script>x</script>'), [["https://a.example/", "https://a.example/"]]);
  // A long run of anything takes no time.
  const before = Date.now();
  for (const long of ["a/", "a.", ")", "#", "WP-", "https://a.example/)"]) links(long.repeat(50_000));
  assert.ok(Date.now() - before < 2_000);
});

test("a reorder is one priority when one does it, else the column renumbered", () => {
  const col = (...ps: [number, number][]) => ps.map(([id, priority]) => ({ id, key: `WP-${id}`, priority }));
  // Up past a lower one: one more; under an older one of the same, as high.
  assert.deepEqual(reorder(col([5, 3], [2, 1]), 1, 0), [{ key: "WP-2", priority: 4 }]);
  assert.deepEqual(reorder(col([1, 3], [6, 3], [5, 1]), 2, 1), [{ key: "WP-5", priority: 3 }]);
  assert.deepEqual(reorder(col([2, 3], [5, 1]), 1, 0), [{ key: "WP-5", priority: 4 }]);
  // To the bottom, and back to the top.
  assert.deepEqual(reorder(col([1, 3], [2, 2], [3, 1]), 0, 2), [{ key: "WP-1", priority: 0 }]);
  assert.deepEqual(reorder(col([1, 3], [2, 2], [3, 1]), 2, 0), [{ key: "WP-3", priority: 4 }]);
  // Between two of the same priority that one can't come between: all of them.
  const tied = col([1, 4], [2, 4], [5, 0]);
  assert.deepEqual(reorder(tied, 2, 1), [
    { key: "WP-1", priority: 3 },
    { key: "WP-5", priority: 2 },
    { key: "WP-2", priority: 1 },
  ]);
  assert.deepEqual(reorder(tied, 1, 1), []);
  assert.deepEqual(reorder(tied, 0, 3), []);
  // Whatever it gives, the column reads in the new order.
  for (const [from, to] of [[0, 1], [1, 0], [2, 0], [0, 2], [1, 2], [2, 1]] as const) {
    const before = col([1, 4], [2, 4], [3, 4]);
    const want = before.map((p) => p.key);
    want.splice(to, 0, want.splice(from, 1)[0]!);
    const changes = new Map(reorder(before, from, to).map((c) => [c.key, c.priority]));
    const after = before.map((p) => ({ ...p, priority: changes.get(p.key) ?? p.priority }));
    after.sort((a, b) => b.priority - a.priority || a.id - b.id);
    assert.deepEqual(after.map((p) => p.key), want, `${from} to ${to}`);
  }
});

test("a package names the uz on it, or that handed it in", () => {
  assert.equal(workerOf({ state: "in_progress", worker: "dev-1" }), "dev-1");
  assert.equal(workerOf({ state: "review", worker: "dev-1" }), "dev-1");
  // Back in the backlog any uz may take it.
  assert.equal(workerOf({ state: "backlog", worker: "dev-1" }), null);
  assert.equal(workerOf({ state: "in_progress", worker: null }), null);
  // An API from before it says none.
  assert.equal(workerOf({ state: "in_progress" }), null);
});

test("a package in progress says when its uz was last heard of, and when it went silent", () => {
  const now = Date.parse("2026-12-31T12:00:00Z");
  const life = (alive_at: string | null, silent = false) => lifeText({ state: "in_progress", alive_at, silent }, now);
  assert.equal(life("2026-12-31T11:58:00Z"), "heard of 2 min ago");
  assert.equal(life("2026-12-31T11:51:00Z", true), "gone silent, last heard of 9 min ago");
  // One from before it could say so, and an API from before it.
  assert.equal(life(null), null);
  assert.equal(lifeText({ state: "in_progress" }, now), null);
  assert.equal(lifeText({ state: "review", alive_at: "2026-12-31T11:58:00Z" }, now), null);
});

test("needs are kind:name, as the API keeps them", () => {
  assert.deepEqual(parseNeeds("Tool:podman, kube:core kube:core"), ["kube:core", "tool:podman"]);
  assert.deepEqual(parseNeeds("  "), []);
  for (const bad of ["silvermoon", "host:silvermoon", "kube:", "tool:a:b"]) assert.equal(parseNeeds(bad), null, bad);
});

test("a package waits until its time, and no longer", () => {
  const wp = { state: "backlog", held_until: "2027-01-31T14:30:00Z", held_for: "the old bastion off for a day" } as const;
  const at = (time: string) => Date.parse(time);
  assert.deepEqual(heldOf(wp, at("2027-01-31T14:29:00Z")), { until: new Date(wp.held_until), what: wp.held_for });
  assert.equal(heldOf(wp, at("2027-01-31T14:30:00Z")), null);
  assert.equal(heldOf({ ...wp, state: "dropped" }, at("2027-01-30T00:00:00Z")), null);
  assert.equal(heldOf({ state: "backlog" }), null);
});

test("a package's links go to the forge, its log says who did what", async () => {
  assert.equal(linkHref({ kind: "forgejo_issue", target: "uzcode/uzcode#223", relation: null }), "https://git.clusterlean.com/uzcode/uzcode/issues/223");
  assert.equal(linkHref({ kind: "pr", target: "uzcode/uzcode#7", relation: null }), "https://git.clusterlean.com/uzcode/uzcode/pulls/7");
  const commit = { kind: "commit", target: "uzcode/uzcode@17e48a25aabbccdd", relation: null } as const;
  assert.equal(linkHref(commit), "https://git.clusterlean.com/uzcode/uzcode/commit/17e48a25aabbccdd");
  const own = "https://git.acme.example";
  assert.equal(linkHref(commit, own), `${own}/uzcode/uzcode/commit/17e48a25aabbccdd`);
  assert.deepEqual(textPieces("#7 and WP-3", "it/uz", own), [{ text: "#7", href: `${own}/it/uz/issues/7` }, " and ", { text: "WP-3", href: "/work?wp=WP-3" }]);
  assert.equal(linkText(commit), "uzcode/uzcode@17e48a25aa");
  assert.equal(linkHref({ kind: "package", target: "WP-4", relation: "blocks" }), "/work?wp=WP-4");
  assert.equal(linkLabel({ kind: "package", target: "WP-4", relation: "blocks" }), "Blocks");
  assert.equal(linkHref({ kind: "session", target: "2026-12-26-abc", relation: null }), null);
  const ev = (kind: WorkEvent["kind"], from: WorkEvent["from_state"], to: WorkEvent["to_state"]) =>
    ({ id: 0, kind, from_state: from, to_state: to, body: "", options: null }) as unknown as WorkEvent;
  assert.equal(eventText(ev("transition", null, "proposal")), "proposed it");
  assert.equal(eventText(ev("transition", "proposal", "backlog")), "approved it");
  const approvedVia = (via: string) => eventText({ ...ev("transition", "proposal", "backlog"), via });
  assert.deepEqual(["console", "uz-work", "api-key", "uz-kube"].map(approvedVia), [
    "approved it on the console",
    "approved it with uz work",
    "approved it with an API key",
    "approved it with uz-kube",
  ]);
  assert.equal(eventText(ev("answer", "parked", "proposal")), "answered, back to be approved with the answer in it");
  assert.equal(eventText(ev("transition", "review", "done")), "accepted it");
  assert.equal(eventText(ev("answer", "review", "in_progress")), "reopened it");
  assert.equal(eventText(ev("answer", "parked", "backlog")), "answered");
  assert.equal(eventText(ev("comment", null, null)), "commented");
  assert.equal(eventText(ev("update", null, null)), "said");
  assert.equal(eventText(ev("update", "in_progress", "backlog")), "put it back in the backlog");
  assert.equal(eventText(ev("edit", "backlog", "proposal")), "edited it, back to proposal");
  const log = [ev("decision", "in_progress", "parked"), ev("answer", "parked", "backlog"), { ...ev("decision", "in_progress", "parked"), id: 9 }];
  assert.equal(lastOf(log, "decision")?.id, 9);
  assert.equal(lastOf(log, "summary"), null);
  assert.equal(await sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("what a package's sessions took is added up, their subagents' too", () => {
  const before = { stats: { ms: 60_000, requests: 3, tools: { bash: { calls: 4 }, task: { calls: 2 } } } };
  const since = {
    stats: {
      ms: 312_000,
      requests: 14,
      input: 10_000,
      cached: 900_000,
      written: 90_000,
      output: 12_000,
      context: { max: 130_000, window: 1_000_000 },
      tools: { bash: { calls: 20, failed: 2 } },
      jobs: { background: 1, outlived: 1, at_once: 2 },
      subagents: [
        { kind: "explore", model: "anthropic/claude-haiku-5.5", requests: 9, cached: 300_000, output: 3000, context: { max: 200_000 }, tools: { grep: { calls: 11 } } },
        { kind: "explore", model: "claude-haiku-5.5", failed: true, requests: 1 },
      ],
    },
  };
  const all = took([before, since]);
  assert.deepEqual([all.sessions, all.uncounted, all.requests, all.calls, all.failedCalls], [2, 1, 27, 37, 2]);
  assert.deepEqual([all.input, all.cached, all.output], [1_300_000, 1_200_000, 15_000]);
  assert.equal(all.context, 130_000, "a subagent's context is its own");
  assert.equal(all.subagents, 4, "two of them only known by their task calls");
  assert.deepEqual(all.kinds.map((k) => [k.name, k.count, k.failed, k.requests, k.context]), [["explore on claude-haiku-5.5", 2, 1, 10, 200_000]]);
  assert.deepEqual([all.jobs.all, all.jobs.atOnce], [2, 2]);
  assert.deepEqual(all.tools.map((t) => t.name), ["bash", "grep", "task"]);
  assert.equal(counted(all), true);
  assert.equal(counted(took([before])), false);
  assert.deepEqual([950, 2100, 12_900, 1_300_000].map(tokens), ["950", "2.1k", "12k", "1.3M"]);
  assert.deepEqual([42_000, 312_000, 3_840_000].map(spell), ["42s", "5m 12s", "1h 04m"]);
  assert.equal(percent(1, 0), 0);
  assert.equal(shortModel("uz anthropic/claude-opus-5.6"), "claude-opus-5.6");
});

test("budgets are typed and read as a person says them", () => {
  assert.deepEqual(["2h", "90m", "1h 30m", "45S", " "].map(parseTime), [7_200_000, 5_400_000, 5_400_000, 45_000, null]);
  for (const bad of ["2", "h", "0m", "1.5h", "-1h", "2d"]) assert.equal(parseTime(bad), undefined, bad);
  assert.deepEqual(["5M", "1.2m", "500k", "7", ""].map(parseTokens), [5_000_000, 1_200_000, 500_000, 7, null]);
  for (const bad of ["M", "0", "-5", "1e9", "5G"]) assert.equal(parseTokens(bad), undefined, bad);
  // What a box shows is what it takes.
  for (const ms of [7_200_000, 5_400_000, 61_000]) assert.equal(parseTime(typedTime(ms)), ms);
  for (const n of [5_000_000, 1_200_000, 12_000, 34_567]) assert.equal(parseTokens(typedTokens(n)), n);
  assert.deepEqual([typedTime(null), typedTokens(null)], ["", ""]);

  const wp = { budget_ms: 7_200_000, budget_tokens: null, used_ms: 7_260_000, used_tokens: 34_100_000, left_ms: -60_000, left_tokens: null };
  assert.equal(usedText(wp), "2h 01m and 34.1M tokens used, 0s left of 2h 00m");
  assert.equal(usedText({}), "", "an API from before budgets");
  assert.equal(amounts(60_000, 5_000_000, " or "), "1m 00s or 5.0M tokens");
  const day = { day: "2026-12-31", used_ms: 60_000, used_tokens: 5, limit_ms: 120_000, limit_tokens: null, paused: false, ends_at: "", zone: "UTC" };
  assert.equal(dayText(day), "1m 00s and 5 tokens of 2m 00s");
  assert.equal(dayText({ ...day, limit_ms: null }), "1m 00s and 5 tokens, with no limit");
});

test("passkeys' bytes go to and from base64url, as the API and the controllers read them", () => {
  const bytes = Uint8Array.from([0, 251, 255, 62, 63, 1]);
  assert.equal(toB64(bytes), "APv_Pj8B");
  assert.deepEqual([...fromB64("APv_Pj8B")], [...bytes]);
  assert.deepEqual([...fromB64(toB64(new Uint8Array(33).fill(7)))], [...new Uint8Array(33).fill(7)]);
});

test("an answer cut off halfway is an error, never an empty one", async () => {
  // Looking again cancels the look before it, whose answer may be half here.
  const half = (ctl?: AbortController) => async () =>
    new Response(
      new ReadableStream({
        pull(c) {
          c.enqueue(new TextEncoder().encode('{"workspaces": ['));
          ctl?.abort();
          c.error(new DOMException("cut off", "AbortError"));
        },
      }),
    );
  const ctl = new AbortController();
  await assert.rejects(answered(half(ctl), ctl.signal), { name: "AbortError" });
  await assert.rejects(answered(half()), /can't reach/);
  await assert.rejects(answered(async () => new Response("<html>not the API</html>")), /on our side/);
  assert.deepEqual(await answered(async () => new Response(null, { status: 204 })), {});
  assert.deepEqual(await answered(async () => new Response("", { status: 201 })), {});
  const no = new Response('{"detail": "No such host.", "missing": "hosts.list"}', { status: 403 });
  await assert.rejects(answered(async () => no), { message: "No such host.", status: 403, missing: "hosts.list" });
});

test("a document's links go to its own files, a place in it, or outside, and nowhere else", () => {
  const file = (name: string) => ({ name, media_type: "image/png", size: 1 });
  const doc = { key: "WP-3", version: 2, files: [file("images/a chart.png"), file("100%.png")] };
  for (const url of ["images/a%20chart.png", "./images/a chart.png", "images/a%20chart.png?raw=1#x"])
    assert.deepEqual(targetOf(url, doc), { file: doc.files[0] }, url);
  assert.deepEqual(targetOf("100%.png", doc), { file: doc.files[1] });
  assert.deepEqual(targetOf("#what-we-found", doc), { place: "doc-what-we-found" });
  assert.deepEqual(targetOf("#user-content-fn-1", doc), { place: "user-content-fn-1" });
  assert.deepEqual(targetOf("https://example.com/a", doc), { outside: "https://example.com/a" });
  for (const url of ["javascript:alert(1)", "JavaScript:alert(1)", " javascript:alert(1)", "java\nscript:alert(1)", "data:text/html,x", "vbscript:x", "//evil.example", "/work", "../other.png", "gone.png", "", "#", "https://"])
    assert.equal(targetOf(url, doc), null, url);
  assert.equal(filePath(doc, "images/a chart.png"), "/work/WP-3/documents/2/files/images/a%20chart.png");
});

test("a delivery has a page of its own", () => {
  assert.equal(documentHref("WP-3", 2), "/work?wp=WP-3&doc=2");
  assert.equal(documentVersion(new URLSearchParams("wp=WP-3&doc=2")), 2);
  for (const bad of ["", "doc=0", "doc=-1", "doc=2x", "doc=1e3"]) assert.equal(documentVersion(new URLSearchParams(bad)), null, bad);
  assert.deepEqual([12, 4200, 999_600, 2_340_000].map(bytesText), ["12 B", "4 kB", "1.0 MB", "2.3 MB"]);
});

test("a document's headings have the ids links to them use", () => {
  const heading = (text: string) => ({ type: "element", tagName: "h2", properties: {} as Record<string, unknown>, children: [{ type: "text", value: text }] });
  const headings = [heading("What we found, in `2027`!"), heading("Next"), heading("Next")];
  headingIds()({ type: "root", children: headings });
  assert.deepEqual(headings.map((h) => h.properties.id), ["doc-what-we-found-in-2027", "doc-next", "doc-next-1"]);
});
