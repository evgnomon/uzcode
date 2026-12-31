<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

<!--
Served on uzcode.ai at /privacy (src/pages/privacy.tsx builds it into the
console), linked from IAM's sign-up page and the console's footer. The
retention it states for bootstrap data is applied by `uz-agent-api`
(`Store::apply_retention`, hourly); its rows about a deleted account go the
next time IAM is asked about it, and within a day at the latest
(`Identity::sweep`, #210). Change one, change the other. The page knows
headings, paragraphs, "- " lists, **bold**, `code` and bare https:// links.
-->

# Privacy notice for uzcode.ai

## Who we are

uzcode.ai is run by **Clusterlean AB** (organisationsnummer 559361-2913,
Nordanväg 3A, 222 28 Lund, Sweden), which decides what is kept about you
here and why: in GDPR terms, the controller. To ask about your data, or to
have it corrected, sent to you or deleted, reach us through the contact
form at https://clusterlean.com/#contact and say it's about your privacy.

We keep as little as we can. uzcode.ai helps you get a cluster of your
own running; once it runs, your people and your data live on your hosts
and in your own IAM, not with us.

## What we keep, why, and for how long

**Your account**: your email address, your username, when you joined, the
roles and groups you hold, and your passkeys (their public half only; the
private half never leaves your device). We need it to let you in and to
know what you may do. It stays while your account does.

**Your authenticator app**: once you set one up, the secret it makes its
codes from, encrypted with a key we keep apart from the database; when you
set it up; whether you want a code by mail at login too; and your recovery
codes, only as hashes, which can't be turned back into the codes. We need
them to check that it's you logging in or setting a new password. They stay
until you replace the app or delete your account. We never learn which app
or phone you use. We mail you when an app is set up or replaced, or a
recovery code is used.

**Sessions**: a cookie that keeps you logged in, and a record of it on our
side. A session lasts at most 30 days. The one-time codes we mail you work
for 10 minutes, and passkey challenges for 5. A login or a new password that
waits for your app's code is kept for 10 minutes, and one that waits for you
to set an app up for 30.

**API keys**: the hash of each key you make (never the key itself), its
name and its permissions. They stay until you revoke them or delete your
account.

**Billing**: your membership, your trial and your subscription's state.
Stripe holds your payment details and invoices; we never see your card.
Invoices are kept for seven years, as the Swedish Bookkeeping Act
(bokföringslagen) requires.

**What you give us to bootstrap your cluster**:

- your cloud provider keys (Hetzner, UpCloud), encrypted. We use them only
  to make and close the servers you ask for. A key stays while it has work
  to do: servers made with it through uzcode.ai, which closing a host
  deletes with the same key, or a host still coming up on one. Once none
  is left and it hasn't been used for 30 days, the bootstrap is done or
  was abandoned, and we delete it. You can delete it yourself at any time.
- the hosts you enrol: their name, machine id, operating system, uzcoded
  version, uptime and the address they last called from. A host's
  enrolment token works once, for a short while; we delete it once it is
  used or runs out. A host stays until you close it or delete your account.

**Logs**: our services log requests (address, time, what was asked) to keep
them running and safe. Logs are deleted after 14 days, and the metrics
built from them after 30.

The legal basis for all of the above is the contract between us (art.
6(1)(b) GDPR): we can't run uzcode.ai for you without it. Invoices are
kept because the law says so (art. 6(1)(c)); request logs and the audit
log because keeping the service safe is our legitimate interest
(art. 6(1)(f)).

## Who else handles it

- **Stripe** takes payments and keeps the invoices.

Our mail (the codes and notices we send you) goes out from our own mail server, on
our own servers; no mailing service sees it.

uzcode.ai runs on servers we rent from **Hetzner Online** in Germany
(Nuremberg, Falkenstein) and Finland (Helsinki), and from **UpCloud** in
Germany (Frankfurt). Your data stays in the EU.

We don't sell your data, share it for advertising, or track you across
other sites.

## Seeing, downloading and deleting your account

At IAM, your account page shows what we hold about you,
`/account/export` downloads it, and `/delete` deletes your account. When
you delete it:

- your subscription at Stripe is cancelled at once, with no refund of the
  running period;
- invoices of what you paid stay with Stripe for seven years (Swedish
  Bookkeeping Act);
- the audit log keeps that the account was deleted, and when; changes our
  staff made on your account are kept as an audit trail;
- your provider keys, hosts, servers and API keys at uzcode.ai go too,
  within a day. Servers uzcode.ai made for you at your cloud provider are
  yours: they keep running there, billed to you, so close the ones you
  don't need first.

## Your rights

You can ask to see, correct, download or delete what we hold about you,
or object to how we use it. If you think we got it wrong, you can
complain to the Swedish Authority for Privacy Protection
(Integritetsskyddsmyndigheten, https://www.imy.se).

## Changes

When this notice changes, the date below changes too, and we'll tell you
by mail if it's something that matters to you.

**Last changed: 31 December 2026**
