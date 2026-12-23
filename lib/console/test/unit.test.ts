// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

import { test } from "node:test";
import assert from "node:assert/strict";
import { withApi } from "../server/app.js";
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
import { filter, opensPalette, score } from "../src/lib/palette.js";
import { presetPermissions } from "../src/lib/api-keys.js";
import { staffUrl } from "../src/lib/staff.js";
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
  assert.equal(safeNext("/pricing"), "/pricing");
  assert.equal(safeNext("//evil.example"), "/account");
  assert.equal(safeNext("/\\evil.example"), "/account");
  assert.equal(safeNext("https://evil.example"), "/account");
  assert.equal(safeNext(undefined), "/account");
  assert.equal(safeNext("https://api.uzcode.ai/oauth/authorize?client_id=forgejo"), "/account");
  // The API's login, which goes on to IAM and back to a page here.
  assert.equal(loginUrl("https://api.uzcode.ai", "/hosts?x=1"), "https://api.uzcode.ai/auth/login?next=%2Fhosts%3Fx%3D1");
  assert.equal(loginUrl("https://api.uzcode.ai", null, true), "https://api.uzcode.ai/auth/login?next=%2Faccount&signup=1");
  assert.equal(loginUrl("https://api.uzcode.ai", "https://evil.example"), "https://api.uzcode.ai/auth/login?next=%2Faccount");
  assert.equal(membershipUrl("https://api.uzcode.ai", "/pricing"), "https://api.uzcode.ai/auth/membership?next=%2Fpricing");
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

test("a page carries the API's address", () => {
  const html = withApi('<html><head><title>x</title></head></html>', 'https://api.uzcode.ai/"x');
  assert.match(html, /<head>\s*<meta name="uz-api" content="https:\/\/api.uzcode.ai\/&quot;x" \/>/);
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
  for (const path of ["/account", "/pricing", "/access", "/"]) assert.equal(lockedPage(path, over), false, path);
  assert.equal(lockedPage("/hosts", { state: "waived", until: null }), false);
  assert.equal(UPGRADE, "/account?upgrade=1");
});

test("what only staff do is on the API's staff port, unless it runs without the edge", () => {
  assert.equal(staffUrl("https://api.uzcode.ai"), "https://api.uzcode.ai:8443");
  assert.equal(staffUrl("https://api.uzcode.ai/"), "https://api.uzcode.ai:8443");
  assert.equal(staffUrl("http://localhost:8000"), "http://localhost:8000");
  assert.equal(staffUrl("https://api.example:9000"), "https://api.example:9000");
});
