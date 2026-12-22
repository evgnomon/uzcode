// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)
//
// IAM's one page: which view it shows goes by the path, and each form
// posts its fields as JSON to the account API on the same host.

"use strict";

const params = new URLSearchParams(location.search);

// `next` as given: a path here, or an address on a site IAM knows.
function wanted() {
  return params.get("next") || "";
}

// An address of another site, as opposed to a path here.
function away(to) {
  return /^https?:\/\//i.test(to);
}

// Where to go once done: a path on this host, or an address elsewhere
// through /back, which only follows it to the sites IAM knows.
function next() {
  const to = wanted();
  if (away(to)) return `/back?to=${encodeURIComponent(to)}`;
  return to.startsWith("/") && !to.startsWith("//") && !to.startsWith("/\\") ? to : "";
}

function show(id) {
  for (const section of document.querySelectorAll("main > section")) {
    section.hidden = section.id !== id;
  }
}

function say(text) {
  const message = document.getElementById("message");
  message.textContent = text || "";
  message.hidden = !text;
}

function fill(section, field, text) {
  for (const el of document.querySelectorAll(`#${section} [data-field="${field}"]`)) {
    el.textContent = text;
  }
}

function field(section, name) {
  return document.querySelector(`#${section} [data-field="${name}"]`);
}

async function call(path, body) {
  const answer = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    credentials: "same-origin",
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = {};
  try {
    data = await answer.json();
  } catch (_) {
    // Not JSON: an error page from on the way.
  }
  return { status: answer.status, data };
}

function day(when) {
  return new Date(when).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" });
}

function membership(m) {
  if (!m || m.state === "none") return "none";
  const until = m.until ? ` until ${day(m.until)}` : "";
  if (m.state === "waived") return "with no end";
  return `${m.state}${until}`;
}

// Off to log in, and back to this very page after.
function logIn() {
  const here = location.pathname === "/" ? next() : location.pathname + location.search;
  location.replace(here ? `/login?next=${encodeURIComponent(here)}` : "/login");
}

async function account() {
  const { data } = await call("/account");
  if (!data.user) return logIn();
  if (data.user.username && next()) {
    location.replace(next());
    return;
  }
  fill("account", "email", data.user.email);
  fill("account", "username", data.user.username || "none yet");
  fill("account", "membership", membership(data.membership));
  document.getElementById("username").hidden = Boolean(data.user.username);
  const list = field("account", "permissions");
  list.replaceChildren(
    ...data.permissions.map((p) => {
      const item = document.createElement("li");
      const code = document.createElement("code");
      code.textContent = p;
      item.append(code);
      return item;
    }),
  );
  field("account", "nothing").hidden = data.permissions.length > 0;
  show("account");
}

// What the membership is now, in a sentence.
function standing(m) {
  const left = m && m.until ? Math.ceil((new Date(m.until) - Date.now()) / 86400000) : 0;
  switch (m && m.state) {
    case "trial":
      return `You're in your free trial: ${left} ${left === 1 ? "day" : "days"} left, until ${day(m.until)}. Become a member to keep going after it.`;
    case "paid":
      return `You're a member, paid until ${day(m.until)}. Thank you!`;
    case "waived":
      return "You're a member, with no end. Nothing to pay.";
    default:
      return "You're not a member yet.";
  }
}

async function membershipPage() {
  const { data } = await call("/account");
  if (!data.user) return logIn();
  const m = data.membership || { state: "none" };
  fill("membership", "state", standing(m));
  const member = m.state === "paid" || m.state === "waived";
  document.getElementById("pay").hidden = member || !data.billing;
  field("membership", "pay-soon").hidden = member || Boolean(data.billing);
  const to = wanted();
  if (to) {
    const back = field("membership", "back");
    back.href = next() || "/";
    back.textContent = away(to) ? `Back to ${new URL(to).host}` : "Back";
    field("membership", "back-link").hidden = false;
  }
  show("membership");
}

async function pay() {
  const button = document.getElementById("pay");
  button.disabled = true;
  say("");
  try {
    const back = wanted() || `${location.origin}/membership`;
    const { status, data } = await call("/billing/checkout", { next: back });
    if (status === 200 && data.url) {
      location.assign(data.url);
      return;
    }
    say(typeof data.detail === "string" ? data.detail : "Paying online isn't open yet. Please write to us.");
  } catch (_) {
    say("We can't reach the server just now. Please try again in a moment.");
  } finally {
    button.disabled = false;
  }
}

async function submit(event) {
  event.preventDefault();
  const form = event.target;
  const button = form.querySelector("button");
  button.disabled = true;
  say("");
  try {
    const fields = Object.fromEntries(new FormData(form));
    const { status, data } = await call(form.dataset.post, fields);
    if (status === 202 && data.code) {
      fill("code", "email", data.email);
      form.reset();
      show("code");
    } else if (status === 200 || status === 201) {
      if (form.dataset.post === "/auth/email/verify") {
        location.assign(next() || "/");
      } else {
        await account();
      }
    } else {
      say(typeof data.detail === "string" ? data.detail : "That didn't work. Please try again.");
      if (status === 410 && form.dataset.post === "/auth/email/verify") show("login");
    }
  } catch (_) {
    say("We can't reach the server just now. Please try again in a moment.");
  } finally {
    button.disabled = false;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  for (const form of document.querySelectorAll("form[data-post]")) {
    form.addEventListener("submit", submit);
  }
  // Moving between the views keeps where to go after.
  for (const link of document.querySelectorAll("a[data-keep]")) {
    if (wanted()) link.search = `?next=${encodeURIComponent(wanted())}`;
  }
  document.getElementById("logout").addEventListener("click", async () => {
    await call("/auth/logout", {});
    location.assign("/login");
  });
  document.getElementById("pay").addEventListener("click", () => void pay());
  const view = location.pathname.replace(/^\/+|\/+$/g, "");
  if (view === "login" || view === "signup" || view === "reset") {
    show(view);
  } else if (view === "membership") {
    membershipPage();
  } else if (view === "access") {
    fill("access", "missing", params.get("missing") || "a permission");
    fill("access", "site", params.get("site") || "that site");
    show("access");
  } else {
    account();
  }
});
