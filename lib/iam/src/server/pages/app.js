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
  logins(data);
  await passkeys();
  show("account");
}

function item(text) {
  const li = document.createElement("li");
  li.textContent = text;
  return li;
}

// The browsers logged in here, and the sites that may get tokens for you.
function logins(data) {
  const now = Date.now();
  const live = (data.sessions || []).filter((s) => !s.revoked_at && new Date(s.expires_at) > now);
  field("account", "sessions").replaceChildren(
    ...live.map((s) => item(`${s.current ? "This browser" : "A browser"}, since ${time(s.created_at)}`)),
  );
  field("account", "authorizations").replaceChildren(
    ...(data.authorizations || [])
      .filter((a) => new Date(a.expires_at) > now)
      .map((a) => item(`The site ${a.client_id}, since ${time(a.created_at)}`)),
  );
}

// `/delete`: the email or username typed in again, and a fresh login or
// passkey touch, then the account is gone.
async function deletePage() {
  const { data } = await call("/account");
  if (!data.user) return logIn();
  const sub = data.subscription;
  field("delete", "billing").hidden = !sub || sub.status === "canceled";
  show("delete");
}

async function deleteAccount(event) {
  event.preventDefault();
  const form = event.target;
  const button = form.querySelector("button");
  const confirm = new FormData(form).get("confirm");
  const ok = await withButton(button, async () => {
    let answer = await call("/account/delete", { confirm });
    if (answer.status === 403 && answer.data.fresh === false && answer.data.passkey) {
      await touchPasskey();
      answer = await call("/account/delete", { confirm });
    }
    if (answer.status === 403 && answer.data.fresh === false) {
      field("delete", "relogin").hidden = false;
    }
    if (answer.status !== 200) {
      throw new Error(typeof answer.data.detail === "string" ? answer.data.detail : "That didn't work.");
    }
  });
  if (ok) show("deleted");
}

// Passkeys (WebAuthn): bytes go back and forth as base64url.
function fromB64(text) {
  const plain = text.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(plain + "=".repeat((4 - (plain.length % 4)) % 4)), (c) => c.charCodeAt(0));
}

function toB64(buffer) {
  const bytes = new Uint8Array(buffer);
  let text = "";
  for (const b of bytes) text += String.fromCharCode(b);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function time(when) {
  return new Date(when).toLocaleString(undefined, { day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" });
}

// A challenge for `purpose`, or a thrown message.
async function challenge(purpose) {
  const { status, data } = await call("/account/passkeys/challenge", { purpose });
  if (status !== 200) throw new Error(typeof data.detail === "string" ? data.detail : "That didn't work.");
  return data;
}

// Has the authenticator make a key for IAM, and keeps it on the account.
async function addPasskey() {
  if (!window.PublicKeyCredential) throw new Error("This browser can't use passkeys.");
  const c = await challenge("register");
  const credential = await navigator.credentials.create({
    publicKey: {
      challenge: fromB64(c.challenge),
      rp: { id: c.rp_id, name: c.rp_name },
      user: { id: fromB64(c.user.id), name: c.user.name, displayName: c.user.display_name },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: c.credentials.map((id) => ({ type: "public-key", id: fromB64(id) })),
      authenticatorSelection: { residentKey: "discouraged", userVerification: "preferred" },
      attestation: "none",
      timeout: c.timeout_ms,
    },
  });
  const r = credential.response;
  const name = credential.authenticatorAttachment === "platform" ? "This device" : "Security key";
  const { status, data } = await call("/account/passkeys", {
    id: toB64(credential.rawId),
    clientDataJSON: toB64(r.clientDataJSON),
    authenticatorData: toB64(r.getAuthenticatorData()),
    publicKey: toB64(r.getPublicKey()),
    publicKeyAlgorithm: r.getPublicKeyAlgorithm(),
    name,
  });
  if (status !== 201) throw new Error(typeof data.detail === "string" ? data.detail : "That didn't work.");
}

// A touch of one of the account's passkeys, for this session.
async function touchPasskey() {
  if (!window.PublicKeyCredential) throw new Error("This browser can't use passkeys.");
  const c = await challenge("assert");
  const credential = await navigator.credentials.get({
    publicKey: {
      challenge: fromB64(c.challenge),
      rpId: c.rp_id,
      allowCredentials: c.credentials.map((id) => ({ type: "public-key", id: fromB64(id) })),
      userVerification: "preferred",
      timeout: c.timeout_ms,
    },
  });
  const r = credential.response;
  const { status, data } = await call("/auth/passkey", {
    id: toB64(credential.rawId),
    clientDataJSON: toB64(r.clientDataJSON),
    authenticatorData: toB64(r.authenticatorData),
    signature: toB64(r.signature),
  });
  if (status !== 200) throw new Error(typeof data.detail === "string" ? data.detail : "That didn't work.");
}

// Runs `step` from `button`, saying what went wrong; whether it worked.
async function withButton(button, step) {
  button.disabled = true;
  say("");
  try {
    await step();
    return true;
  } catch (err) {
    say(err && err.name === "NotAllowedError" ? "No touch came; try again." : String((err && err.message) || err));
    return false;
  } finally {
    button.disabled = false;
  }
}

async function passkeys() {
  const { status, data } = await call("/account/passkeys");
  if (status !== 200) return;
  const list = field("account", "passkeys");
  list.replaceChildren(
    ...data.passkeys.map((p) => {
      const item = document.createElement("li");
      const used = p.last_used_at ? `, last touched ${time(p.last_used_at)}` : "";
      item.textContent = `${p.name}: added ${day(p.created_at)}${used}`;
      return item;
    }),
  );
  field("account", "no-passkeys").hidden = data.passkeys.length > 0;
  const touch = field("account", "touch");
  touch.textContent = data.touch_until ? `Touched: staff powers are open until ${time(data.touch_until)}.` : "";
  touch.hidden = !data.touch_until;
  document.getElementById("touch-passkey").hidden = data.passkeys.length === 0;
}

// `/passkey?next=...`: a touch, then on to where the person was going.
async function passkeyPage() {
  const { status, data } = await call("/account/passkeys");
  if (status === 401) return logIn();
  field("passkey", "none").hidden = status === 200 && data.passkeys.length > 0;
  const go = document.getElementById("passkey-go");
  go.textContent = status === 200 && data.passkeys.length > 0 ? "Touch it" : "Add a passkey";
  go.onclick = async () => {
    const { data: now } = await call("/account/passkeys");
    const step = now.passkeys && now.passkeys.length > 0 ? touchPasskey : addPasskey;
    if (!(await withButton(go, step))) return;
    if (step === addPasskey) return passkeyPage();
    location.assign(next() || "/");
  };
  show("passkey");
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

// When the subscription renews or ends, and whether the last payment failed.
function renewal(sub) {
  if (!sub || !sub.currentPeriodEnd) return "";
  if (sub.status === "past_due") return "Your last payment didn't go through: update your card to keep your membership on.";
  if (sub.status === "canceled") return "";
  return sub.cancelAtPeriodEnd
    ? `It ends on ${day(sub.currentPeriodEnd)}, and won't renew.`
    : `It renews on ${day(sub.currentPeriodEnd)}.`;
}

// What a membership costs, as Stripe has it. Where paying is off, or Stripe
// doesn't say, the page names no amount.
async function price() {
  const { data } = await call("/billing/price");
  const p = data.price;
  field("membership", "price").hidden = !p;
  if (!p) return;
  const currency = { style: "currency", currency: p.currency };
  // The amount is in the currency's smallest unit; "10", not "10.00".
  const digits = new Intl.NumberFormat(undefined, currency).resolvedOptions().maximumFractionDigits;
  const amount = p.amount / 10 ** digits;
  const shown = Number.isInteger(amount) ? { ...currency, minimumFractionDigits: 0 } : currency;
  fill("membership", "amount", new Intl.NumberFormat(undefined, shown).format(amount));
  fill("membership", "per", `${p.every === 1 ? `a ${p.interval}` : `every ${p.every} ${p.interval}s`}, per person`);
}

// Back from paying, the payment lands a moment after us: look again every
// two seconds, for a minute, then go on to where the member was headed.
let checks = 0;

async function membershipPage() {
  const { data } = await call("/account");
  if (!data.user) return logIn();
  const m = data.membership || { state: "none" };
  const member = m.state === "paid" || m.state === "waived";
  const waiting = params.get("paid") === "1" && !member && checks < 30;
  if (params.get("paid") === "1" && m.state === "paid" && next()) {
    location.replace(next());
    return;
  }
  fill("membership", "state", standing(m));
  const renews = m.state === "paid" ? renewal(data.subscription) : "";
  fill("membership", "renews", renews);
  field("membership", "renews").hidden = !renews;
  field("membership", "confirming").hidden = !waiting;
  document.getElementById("pay").hidden = member || waiting || !data.billing;
  document.getElementById("portal").hidden = !(data.billing && data.subscription);
  field("membership", "pay-soon").hidden = member || waiting || Boolean(data.billing);
  if (waiting) {
    checks += 1;
    setTimeout(membershipPage, 2000);
  }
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

// Off to Stripe's portal, to change the card or cancel, and back here.
async function portal() {
  const button = document.getElementById("portal");
  button.disabled = true;
  say("");
  try {
    const { status, data } = await call("/billing/portal", { next: wanted() || "/membership" });
    if (status === 200 && data.url) {
      location.assign(data.url);
      return;
    }
    say(typeof data.detail === "string" ? data.detail : "That didn't work. Please try again.");
  } catch (_) {
    say("We can't reach the server just now. Please try again in a moment.");
  } finally {
    button.disabled = false;
  }
}

// Sign up's bot check (#202): a challenge from IAM, solved in a Web
// Worker (/captcha.js) while the form is filled in. Each one is taken
// once, so a new one is started after every try.
let proof = null;

function solveChallenge() {
  proof = (async () => {
    const { status, data } = await call("/auth/challenge");
    if (status !== 200) throw new Error("We couldn't check you're not a bot just now. Please try again in a moment.");
    const number = await new Promise((resolve, reject) => {
      const worker = new Worker("/captcha.js");
      worker.onmessage = (event) => {
        worker.terminate();
        resolve(event.data.number);
      };
      worker.onerror = () => {
        worker.terminate();
        reject(new Error("Your browser couldn't run the bot check. Reload the page and try again."));
      };
      worker.postMessage({ salt: data.salt, challenge: data.challenge, maxnumber: data.maxnumber });
    });
    if (number === null) throw new Error("The bot check didn't work out. Reload the page and try again.");
    const expires = Number(new URLSearchParams(data.salt.split("?")[1] || "").get("expires")) * 1000;
    const payload = btoa(JSON.stringify({
      algorithm: data.algorithm, challenge: data.challenge, number, salt: data.salt, signature: data.signature,
    }));
    return { payload, expires };
  })();
  proof.catch(() => {});
}

// A solved challenge with a minute left at least, saying "checking" while
// it's being solved.
async function solvedChallenge() {
  const checking = field("signup", "checking");
  checking.hidden = false;
  try {
    let solved = await (proof || (solveChallenge(), proof)).catch(() => null);
    if (!solved || solved.expires - Date.now() < 60000) {
      solveChallenge();
      solved = await proof;
    }
    proof = null;
    return solved.payload;
  } finally {
    checking.hidden = true;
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
    const signup = form.dataset.post === "/auth/email/signup";
    if (signup) {
      try {
        fields.altcha = await solvedChallenge();
      } catch (err) {
        say(String((err && err.message) || err));
        solveChallenge();
        return;
      }
    }
    const { status, data } = await call(form.dataset.post, fields);
    if (signup && status !== 202) solveChallenge();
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
  document.getElementById("portal").addEventListener("click", () => void portal());
  const add = document.getElementById("add-passkey");
  add.addEventListener("click", async () => {
    if (await withButton(add, addPasskey)) await passkeys();
  });
  const touch = document.getElementById("touch-passkey");
  touch.addEventListener("click", async () => {
    if (await withButton(touch, touchPasskey)) await passkeys();
  });
  document.getElementById("delete-form").addEventListener("submit", (event) => void deleteAccount(event));
  document.getElementById("relogin").addEventListener("click", async () => {
    await call("/auth/logout", {});
    location.assign(`/login?next=${encodeURIComponent("/delete")}`);
  });
  const view = location.pathname.replace(/^\/+|\/+$/g, "");
  if (view === "login" || view === "signup" || view === "reset") {
    show(view);
    if (view === "signup") solveChallenge();
  } else if (view === "membership") {
    price().catch(() => {});
    membershipPage();
  } else if (view === "passkey") {
    passkeyPage();
  } else if (view === "delete") {
    deletePage();
  } else if (view === "access") {
    fill("access", "missing", params.get("missing") || "a permission");
    fill("access", "site", params.get("site") || "that site");
    show("access");
  } else {
    account();
  }
});
