// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)
//
// IAM's one page: which view it shows goes by the path, and each form
// posts its fields as JSON to the account API on the same host.

"use strict";

const params = new URLSearchParams(location.search);

// Where to go once logged in: only a path on this host.
function next() {
  const to = params.get("next") || "";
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

function membership(m) {
  if (!m || m.state === "none") return "none";
  const until = m.until ? ` until ${new Date(m.until).toLocaleDateString()}` : "";
  if (m.state === "waived") return "with no end";
  return `${m.state}${until}`;
}

async function account() {
  const { data } = await call("/account");
  if (!data.user) {
    const to = next() ? `?next=${encodeURIComponent(next())}` : "";
    location.replace(`/login${to}`);
    return;
  }
  if (data.user.username && next()) {
    location.replace(next());
    return;
  }
  fill("account", "email", data.user.email);
  fill("account", "username", data.user.username || "none yet");
  fill("account", "membership", membership(data.membership));
  document.getElementById("username").hidden = Boolean(data.user.username);
  const list = document.querySelector('#account [data-field="permissions"]');
  list.replaceChildren(
    ...data.permissions.map((p) => {
      const item = document.createElement("li");
      const code = document.createElement("code");
      code.textContent = p;
      item.append(code);
      return item;
    }),
  );
  document.querySelector('#account [data-field="nothing"]').hidden = data.permissions.length > 0;
  show("account");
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
  // Moving between log in, sign up and reset keeps where to go after.
  for (const link of document.querySelectorAll("a[data-keep]")) {
    if (next()) link.search = `?next=${encodeURIComponent(next())}`;
  }
  document.getElementById("logout").addEventListener("click", async () => {
    await call("/auth/logout", {});
    location.assign("/login");
  });
  const view = location.pathname.replace(/^\/+|\/+$/g, "");
  if (view === "login" || view === "signup" || view === "reset") {
    show(view);
  } else if (view === "access") {
    fill("access", "missing", params.get("missing") || "a permission");
    fill("access", "site", params.get("site") || "that site");
    show("access");
  } else {
    account();
  }
});
