<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# ADR-0003: Identity and access, from iam.clusterlean.com

- **Status:** Accepted
- **Date:** 2026-12-22
- **Deciders:** Platform team
- **Milestone:** https://git.clusterlean.com/uzcode/uzcode/milestone/19 ("No access without a grant")
- **Issue:** #162
- **Related:** #160, #161, #163, #164, #165, #166, #167, #168, #169, #170, #171, #172;
  [ADR-0001](ADR-0001-network-zoning-and-cluster-topology.md) (admin access),
  [ADR-0002](ADR-0002-node-groups.md) (bastions)
- **Followed by:** [ADR-0004](ADR-0004-one-company-per-iam.md): one company
  per IAM. Each company that runs its own uzcode runs its own IAM with it, on
  its own endpoint (`IAM_URL`); an `owner` role above
  `staff`; the `uz-iam` path is audited too.
  [ADR-0008](ADR-0008-no-environment-no-action.md): no environment, no action.
  A permission over resources is held in an environment, by a grant there, and
  that's how things are shared. iam.clusterlean.com has the accounts of
  everyone on uzcode.ai.

## Context

What we sell is access to the endpoint, per person: €10 a month after a
7-day trial (https://evgnomon.org/posts/done-right-today/). Today nothing
in the code knows that.

- Every API route only checks that the caller is logged in: `Client` in
  `lib/api/src/extract.rs` turns an `X-API-Key` header or the `uz_session`
  cookie into an `ApiKeyRecord`, and that's the whole check. What keeps
  users apart is that each query filters on the caller's `user_id`.
- An API key can do whatever its owner can, and never runs out
  (`issue_api_key(user_id, label)`, `lib/api/src/routes/auth.rs`).
- Any account can log in to git.clusterlean.com: `/oauth/authorize`
  hands a code to anyone logged in, and Forgejo makes the account on first
  login.
- Billing (`lib/api/src/billing.rs`, Stripe) only decides what the
  pricing page says; `is_live` gates nothing.
- Until #160 and #161, any account could start the model container on the
  API host, and phone OTP made accounts with no check at all.

Accounts live in `uz-agent-api`'s own tables, and it is also the OIDC
issuer for Forgejo (`forgejo_oidc`) and for the clusters' admin shells
(`KubeTokens`, `lib/api/src/oidc.rs`). Clusterlean will have more than one
product, and each would grow its own accounts the same way.

## Decision drivers

1. Nothing is allowed by default: a new account can't spend our money or
   reach our systems.
2. One identity per person, across every component, so a person signs up
   and pays once.
3. The same rules for everyone. No user is special in the code: not the
   founder, not staff, not a test account.
4. What a request may do is answered with one query on the user's shard
   (the API's tables are sharded per user, `lib/api/src/schema.rs`).
5. A customer's systems never depend on their payment to keep running.
6. One small team: no second stack to run and learn before it pays off,
   Rust-native code we already have, and a path to a service of its own.

## Considered options

| Option | Summary | Outcome |
|---|---|---|
| A. Checks where they're needed | An `is_admin` column, a `subscribed` check here and there | Rejected: every route is one forgotten check from open, and Hamed becomes a special case in the code |
| B. An off-the-shelf IAM (Keycloak, Zitadel, Authentik, Ory) | Run it, point everything at it | Rejected for now: another stack with its own database, UI and upgrades, while we already run accounts and an OIDC issuer in Rust; membership from billing would still be ours to write |
| C. A relationship engine (OpenFGA, SpiceDB) | Zanzibar-style tuples for every resource | Rejected for now: "the owner, and whoever's given" plus flat permissions covers what we sell; revisit with sharing |
| D. OAuth scopes on tokens only | Each token lists what it may do | Rejected alone: says nothing about who may get which scope, or for how long; kept as the token half of E |
| E. Our own IAM: groups, roles and permissions, nothing by default, in `lib/iam` | A library in `uz-agent-api`, then iam.clusterlean.com | **Chosen** |

## Decision

### Identity lives in IAM

There is one identity per person, made at iam.clusterlean.com.
clusterlean.com offers the membership (#172, ADR-0007), and it's paid at
iam.clusterlean.com, where the account is. uzcode.ai,
Forgejo and the clusters' admin shells all get identity from IAM over
OIDC; none of them keeps accounts of its own.

An identity's id (`sub`) is the `user_id` every row already carries, so
moving accounts into IAM changes no owner (#171).

iam.clusterlean.com is Clusterlean's own IAM, and the login of uzcode.ai:
everyone who uses that has an account there. Whoever runs a deployment of
their own runs their own IAM with it, from the same code, on its own
endpoint ([ADR-0004](ADR-0004-one-company-per-iam.md),
[ADR-0008](ADR-0008-no-environment-no-action.md)).

### An authenticator app is mandatory, a mailed code is optional

Decided by evgnomon on 2026-12-31 (#300). Before, a login took the password
and a mailed code, and a reset only a mailed code, so whoever had the mailbox
had the account, and with it what the account may approve.

- Every account has an authenticator app (TOTP) as its second factor. A new
  one confirms its address with a mailed code, then sets the app up, and has
  no session until it did.
- A login takes the password and the app's code. A mailed code on top is
  each account's choice, off by default, and never replaces the app's.
- A new password takes the mailed code and the app's code. Until both are
  right the old one works and there's no session.
- Ten recovery codes, each good once, stand in for the app. Another app, or
  new recovery codes, take a code: a session alone isn't enough. The app is
  replaced, never turned off.
- An account from before this sets its app up at its next login, after the
  password and a mailed code. One with staff permissions or `work.approve`
  can't do that after a reset, as its mailbox would still be enough: it takes
  the password it had, or the break-glass way (`uz-iam iam app`, ADR-0004).
- No app passwords, anywhere: one would go around all of this.
- Passkeys are something else and stay as they are: a touch opens the staff
  permissions (below), and the app doesn't stand in for it.

It was rolled out in two steps, so nobody was locked out: first an app was
possible, and once evgnomon and the daily walk had logged in with theirs it
became mandatory, which is the default. `UZ_IAM_APP_REQUIRED=0` gives another
deployment the same first step. How it works inside is in `lib/iam/README.md`.

### Nothing is allowed by default

A new identity, with no grant at all, can:

- log in and out, and reset its password;
- pick a username;
- see its account (`GET /account`, `/auth/me`);
- ask for access, or pay (`/billing/*`).

Everything else is a permission. Asking for access is, for now, the page
a 403 leads to: it names what's missing and how to get it (pay, or ask
staff). A queue of requests can come later.

### Permissions, roles and groups

- A **permission** is named `area.action`. The first set, by what it
  opens:

  | Permission | Opens |
  |---|---|
  | `hosts.list` | `GET /hosts` |
  | `hosts.enroll` | `POST /hosts/enrollments` (what `uz daemon register` and the kube join need) |
  | `hosts.delete` | `DELETE /hosts/{host}` |
  | `groups.list`, `groups.rotate` | `GET /groups`, `POST /groups/{host}/{group}/rotate` |
  | `workspaces.list`, `workspaces.manage` | `GET /workspaces`; make, start, stop, close |
  | `workspaces.shell` | a workspace's shell ticket (`POST /workspaces/{host}/{name}/shell`) |
  | `shell.admin` | `POST /hosts/{host}/shell` and the cluster ID tokens for admin shells |
  | `servers.list`, `servers.create`, `servers.delete` | `GET /servers*`, `POST /servers`, `DELETE /servers/{id}` |
  | `catalog.sync` | `POST /servers/sync`, which writes the catalog every user shares |
  | `providers.credentials` | `/providers/*/credentials` |
  | `tasks.list`, `tasks.cancel` | `GET /tasks*`, `DELETE /tasks/{id}` |
  | `api_keys.manage` | `/auth/api-keys*` |
  | `login.forgejo` | an OIDC code for client `forgejo` |
  | `membership.waived` | `member` with no end (below) |
  | `iam.manage` | granting and taking away roles and groups |
  | `iam.grant_privileged` | granting and taking away roles `staff` and `owner`, and places in group `staff` (ADR-0004) |

  A new route comes with the permission it needs, or goes on the short
  public list (#164). The router won't build a route with neither, and a
  test walks the route table to keep it so. Routes that take a signed,
  short-lived ticket instead of a token (`/workspaces/shell`,
  `/workspaces/act`) are on that list: the permission is checked when the
  ticket is made, and the ticket is good for that one thing only.
- A **role** is a named set of permissions. A user holds a role directly,
  optionally until a time (`user_roles`: user, role, until).
- A **group** holds members and roles. Its members hold its roles for as
  long as they're in it.
- A user's permissions are the union of what their current roles and their
  groups' roles give. A user with neither has none.

The first roles and groups:

- Role **`member`**: what a paying user does with their own resources:
  `hosts.*`, `groups.*`, `workspaces.*`, `shell.admin`, `servers.list`,
  `servers.create`, `servers.delete`, `providers.credentials`, `tasks.*`,
  `api_keys.manage`. Not `catalog.sync`, not `login.forgejo`, not
  `iam.manage`. `shell.admin` is in it because a customer's bastions are
  their own; owning the host is still required (below).
- Role **`staff`**: `membership.waived`, `login.forgejo`, `catalog.sync`,
  `iam.manage`. The last two are ADR-0001's `staff` zone (`iam::STAFF_ONLY`,
  #185): their routes answer 404 on the internet and are served on port
  8443 of the same name to the mesh only, through the bastion, and every
  call to them is in the audit log. A session or token carries them only
  for 12 hours after a passkey touch at IAM (WebAuthn, `iam::TOUCH_HOURS`,
  #186); a password, a mailed code, an authenticator app's code or an API key
  never does. `uz iam`
  logs in with one and calls the management API from the mesh.
- Role **`owner`** (ADR-0004, #206): everything `staff` holds, and
  `iam.grant_privileged`, staff-only too. Only it gives or takes away
  `staff` and `owner`, or a place in group `staff`; and nobody gives or
  takes away a role or a group carrying a permission they don't hold
  (`iam::may_change`).
- Group **`staff`**: roles `member` and `staff`.
  hamed.ghasemzadeh@clusterlean.com is in it.
- ADR-0004 puts a role **`owner`** above `staff`: only an owner grants
  `staff` or `owner` or changes group `staff`, and nobody grants a role
  with permissions they don't hold (#206).

The roles are part of what the product is, so they come with the code
(seeded by a migration). Who is in which group is data: it's set with the
management command (`uz-iam iam ...` at IAM; `uz-agent-api iam ...` until
#171), never in the code.
Every grant records who gave it and when, and `iam show EMAIL` says what a
user has and why.

### The rules apply to everyone

Hamed is not special in the code. Whatever he can do that a member can't
comes from group `staff`, and anyone else in it can do the same. An
exception is a permission, given by a role or a group, and it shows up in
`iam show` like everything else.

### Membership

Role `member` is held while the identity has time left:

- **Trial:** 7 days from sign-up, once per identity: a `user_roles` row
  for `member` with `until` set (#165). The trial is ours, not the payment
  provider's.
- **Paid:** €10 a month, through Paddle (#169; Stripe until then). Each
  billing event moves `until` to the end of the paid period. Cancelling
  lets it run to that end. Paying during the trial starts the paid period
  when the trial ends.
- **Waived:** `membership.waived` holds `member` with no end, wherever the
  permission comes from. That's role `staff`'s, so group `staff`'s.

`GET /account` says which it is: `{membership: {state: trial|paid|waived|none, until}}`,
so the console can show the days left and the way to upgrade (#168).

### Owners

Whoever makes a resource owns it, sees it and can destroy it; nobody else
sees it unless given. Every row already carries its `user_id`; this makes
it the rule rather than a habit. A permission is always over the caller's
own resources: `hosts.delete` deletes your hosts, not anyone's.
Permissions that reach across owners would get names of their own (say,
`hosts.list_any`), and nobody holds one today, staff included.

Sharing is decided in [ADR-0008](ADR-0008-no-environment-no-action.md):
resources belong to an environment, and a grant gives a person a role in it.
With that built, "the caller's own resources" above reads "the resources of the
environment the call names", and an environment's owner has them, not the person
who made each one. Staff still get into nobody's.

### Tokens carry a clear set of permissions

- A **browser session** has all of the user's permissions, as they are at
  each request, and runs out after 30 days as now.
- An **API key** has only the permissions chosen when it was made, and
  never more than its user has at the time of use: what it can do is the
  smaller of the two. A key made during the trial stops when the trial
  does. Keys may have an end date. Keys made before this get `hosts.enroll`
  only (#166).
- Asking for a permission you don't have, for a key or a request, is a 403
  that names it: `{"detail": ..., "missing": "hosts.enroll"}`.
- Each OIDC client names the permission it needs (`forgejo` needs
  `login.forgejo`). Without it, `/oauth/authorize` shows the "you need
  access" page and hands out no code (#167).
- Once IAM is its own service (#170), its tokens carry the permissions
  (a `permissions` claim in the ID and the access token), so a service
  checks a request without calling IAM each time. They live ten minutes;
  a site gets new ones with its refresh token (30 days unused, replaced
  at each use), and each refresh reads the permissions again and gives
  nothing to someone who no longer holds what the site needs. So taking
  a grant away lands within ten minutes. `uz-agent-api` keeps its own
  browser sessions and API keys (#171): for those it asks IAM what the
  identity holds now (`/oauth/subjects/{id}`, with its client's secret)
  and keeps the answer a minute, so a grant taken away lands there within
  a minute.

### The endpoint, not the systems

With no membership, nothing on uzcode.ai works except the account and
upgrade pages. Nothing is deleted, and the customer's hosts keep running
and calling home: heartbeat, registering with a token made earlier, and
the relay socket work on the host's own secret and need no user
permission. A customer's systems may depend on the endpoint to send
changes back, never to keep running.

### Where the code lives

`lib/iam`, a library linked by `uz-agent-api` first (#163): tables in
`lib/api/migrations` for now, with placements in `src/schema.rs`, so a
check is one query on the user's shard. Then its own service at
iam.clusterlean.com (#170), with accounts, sessions, the OIDC issuer,
roles and groups, and billing; uzcode.ai, Forgejo and the clusters trust
it (#171).

## Order of work

1. Close today's exposures: #160 (`/models/*`), #161 (phone sign-in).
2. `lib/iam` with the tables, `iam::permissions`, the management command
   and the seeds (#163).
3. Every route asks for a permission (#164).
4. Then, in any order: membership (#165), API keys with permissions
   (#166), Forgejo and admin shells behind permissions (#167). After #165:
   the console's trial bar and lock (#168), Paddle (#169).
5. IAM as its own service (#170), then everything trusts it (#171), then
   clusterlean.com as the front door (#172, needs #169 too).

## Consequences

### Good

- A new account can't reach anything that costs money or touches our
  systems; it gets there by paying, or by being given access.
- Every route says what it needs, and a test keeps it that way.
- "Why can she do that?" has one answer: `iam show`.
- One sign-up for every Clusterlean product, and one place to pay.
- An unpaid membership never takes a customer's systems down.

### Bad

- A permission check on every request: one more query per request, until
  tokens carry the permissions.
- More to keep in the console: locked pages, a trial bar, 403s that say
  what's missing.
- Accounts, sessions and the OIDC issuer move once more, into IAM, with a
  data migration (#170).
- We own IAM's security ourselves: a bug in `lib/iam` opens everything it
  guards.

### Risks and mitigations

| Risk | Mitigation |
|---|---|
| A route ships without a check | The router refuses to build it; the route-table test (#164) |
| Hamed locks himself out when #164 deploys | `staff` seeded and checked with `iam show` before the deploy; his resources moved to his account first (#163) |
| A leaked API key | Keys carry only what was chosen, can run out, and never exceed the user's current permissions (#166) |
| A host stops working when its owner's trial ends | Host routes need no user permission; an e2e test with an expired trial and a heartbeating host (#165) |
| A billing webhook lost or late | The subscription is read back from the provider on each event, as `billing.rs` does today |
| Losing the management command's access (the database) | Grants are rows in the API's database, managed from the API's own binary; its backups cover them |

## Open questions

- Whether Forgejo is part of membership (`login.forgejo` in `member`); for
  now it's staff only (#167).
- A queue for access requests.

## Revisit when

- Customers want to share a single resource, not an environment (which
  ADR-0008 does): look at option C again.
- A second product signs in through IAM and needs permissions of its own
  (a prefix per product, say `uzcode.hosts.enroll`).
- Paying per team rather than per person.
