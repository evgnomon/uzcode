<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# uz-agent-api

Rust (axum + sqlx) backend for uzcode agent: accounts, API keys, cloud
provider credentials, servers and their background tasks. It has no pages
of its own: `GET /` sends a browser to the console, where accounts are made
and logged in to (see "The console's account API" below).

## JSON auth API

- `GET /auth/me` — send `X-API-Key: <api_key>` header
- `POST /auth/logout` — send `X-API-Key: <api_key>` header
- `POST /auth/api-keys`, `GET /auth/api-keys`, `DELETE /auth/api-keys/{id}` — manage the
  caller's API keys. `POST` takes `permissions` (required: what the key may do, each one
  the caller has, else a 403 naming it) and an optional `expires_at` (RFC 3339). At use a
  key does what it was given and its owner still has, whichever is less, so a key made in
  the trial stops when the trial does. A browser session (`uz_session`) carries all of its
  user's permissions and runs out after 30 days. Keys made before keys carried permissions
  were given `hosts.enroll` only (`legacy: true` in the list). `GET /account` says what the
  credential it's called with may do (`permissions`).

Errors are `{"detail": "..."}`; a request that fails validation is a 422 whose
`detail` is a list of `{type, loc, msg}`, and one the caller hasn't the permission for is a
403 that names it: `{"detail": "...", "missing": "hosts.enroll"}`.

## Providers, servers and tasks

- `PUT|GET|DELETE /providers/{provider}/credentials`, `GET /providers/credentials` —
  per-user provider credentials (`hetzner`, `upcloud`), encrypted at rest.
- `GET /servers/types`, `POST /servers/sync`, `GET /servers/catalog` — the provider catalog,
  in our own type terminology (`{series}-{city}`, e.g. `x1-fsn`).
- `POST /servers`, `DELETE /servers/{id}` — start a create/delete task and return it (`202`).
  New servers get the provider account key named by `ssh_key_name` in the create body
  (`id_ed25519` if left out). The optional `ssh_public_key` is imported under that name
  only when the account doesn't have that key (or a copy of it under another name) yet.
- `GET /servers`, `GET /servers/{id}`, `GET /tasks`, `GET /tasks/{id}`.

See [docs/uzcode-agent-architecture.md](../../docs/uzcode-agent-architecture.md)
("Provider resources and tasks").

## Hosts calling home

The uzcode daemon (`uzcoded`) on a host registers itself and checks in every few
minutes; `uz daemon register` sets that up (see `lib/daemon/README.md`).

- `POST /hosts/enrollments` — with the user's `X-API-Key`: a one-time token, good for an
  hour, that `uz daemon register` hands to a host. `{ "token", "expires_at" }`
- `POST /hosts/register` — `{ "token", "name", "machine_id", "version", "arch", "os" }`
  → `{ "id", "secret", "heartbeat_seconds" }`. Uses the token up. The same `machine_id`
  registering again for the same user keeps its row and gets a new secret.
- `POST /hosts/heartbeat` — `Authorization: Bearer <secret>`,
  `{ "version", "uptime_seconds", "modules": [{ "name", "status", "detail"? }] }`.
  A `401` means the host was removed, and the daemon stops calling.
- `GET /hosts?q=&state=all|online|offline|failing&sort=name|quiet&limit=50&offset=0` — a
  page of the user's hosts (at most 200), each `online` while it called within three
  heartbeats and `failing` when online with a module in error. `q` matches the name, OS,
  version and address. The answer has the `total` over all pages and `counts` per state for
  the search, so the console never needs every host at once.
- `DELETE /hosts/{id}` — forget a host; it stops calling home.

Enrollment tokens and secrets are minted with the owner's shard in front, so `host_enrollments` and `hosts` live with the user. Only their hashes are kept.

## Run

Every API instance must be given a name — the process refuses to start
without one, because a task's assignee is a node name, and it is also what
addresses the task (see
[docs/uzcode-agent-architecture.md](../../docs/uzcode-agent-architecture.md),
"Horizontal scaling"). It needs a PostgreSQL database; migrations run on
startup.

```sh
UZCODE_AGENT_NODE_NAME=api-1 cargo run   # http://localhost:8000
```

`make build` / `make install` / `make check` work as in the other Rust
libraries.

The full stack — two Caddy load balancers, two named API instances, two
PostgreSQL instances — comes up with:

```sh
make up   # from the repo root: http://localhost:8430 (and :8431)
```

## Configuration

Settings are read from `UZCODE_AGENT_*` environment variables, and from a
`.env` file in the working directory (the environment wins). Copy
`.env.example` to `.env` and adjust as needed.

- `UZCODE_AGENT_BIND` — listen address, default `0.0.0.0:8000`.
- `UZCODE_AGENT_HETZNER_API_BASE` / `UZCODE_AGENT_UPCLOUD_API_BASE` — override a
  provider's API base URL, e.g. to point at a fake in tests.
- `RUST_LOG` — log filter, default `info`.

The console (uzcode.ai) and its accounts:

- `UZCODE_AGENT_CONSOLE_URL` — where the console's pages are, default `http://localhost:8080`.
  They call the API straight from the browser, so it is always an allowed origin, and Stripe
  sends people back there. Cookies are `Secure` once it is `https://`.
- `UZCODE_AGENT_COOKIE_DOMAIN` — the domain the session cookie is set for, e.g. `uzcode.ai`,
  so the console's own server sees it too.
- `UZCODE_AGENT_SMTP_PASSWORD` — mail for the sign up and log in codes is on once it is set;
  `_SMTP_HOST` (default `mail.clusterlean.net`), `_SMTP_PORT` (465, TLS; others STARTTLS),
  `_SMTP_USER` (`no-reply@uzcode.ai`), `_SMTP_FROM`. Without it the codes go to the log on
  an `http://` console, and can't go out on an `https://` one.
- `UZCODE_AGENT_STRIPE_SECRET_KEY`, `_STRIPE_PRICE_ID`, `_STRIPE_WEBHOOK_SECRET` — billing is
  on once all three are set; Stripe's webhook goes to `/stripe/webhook`.

A missing database is made on start, so a new deployment needs nothing done by hand.

Horizontal scaling settings:

- `UZCODE_AGENT_NODE_NAME` (required) — this instance's name, e.g. `api-1`. Tasks this instance
  starts are assigned to it, only it sweeps them, and the name is what places them: `tasks`
  is partitioned on the assignee, so a node's whole backlog is one query on one database.
- `UZCODE_AGENT_DATABASE_URL` — the main/first PostgreSQL instance: what a null partition key
  resolves to, and where the `shard_ranges` map is read from. The SQLAlchemy spelling
  `postgresql+asyncpg://` is still accepted.
- `UZCODE_AGENT_SHARDS` — the other instances keyed by partition key, as JSON, e.g.
  `{"b": "postgres-2:5432/uzcode-agent"}`. Driver and credentials are reused from
  `UZCODE_AGENT_DATABASE_URL`, since every instance runs the identical schema under the identical
  role. On the first boot of an empty deployment the 65536 virtual shards are split evenly
  over these instances plus the main one — **once per table**, since `shard_ranges` holds a
  map per table. Afterwards a row's instance is found by hashing the key of the table it
  belongs to, or of the parent it hangs off (see `src/schema.rs`).

## The console's account API

- `GET /account` — who's looking (`user` is null for nobody), their membership
  (`{state: trial|paid|waived|none, until}`) and their billing.
- `POST /auth/email/signup`, `/auth/email/login`, `/auth/email/reset` — `{email, password}`;
  mails a six digit code and sets the `uz_otp` cookie.
- `POST /auth/email/verify` — `{code}`; logs the browser in with the `uz_session` cookie, a
  session API key good for 30 days. `X-API-Key` works everywhere the cookie does.
- `POST /billing/checkout`, `/billing/portal` — `{url}` to send the browser to.
- `POST /stripe/webhook` — Stripe's events, signed.

An unsafe request with an `Origin` from a page the API doesn't know is turned away (403).
`uz-agent-api import-console URL` copies the console's old database over.

## Who may do what

A new account gets nothing by default. What it may do comes from roles, which it holds directly
(maybe until a set time), and from groups it's in (ADR-0003, `lib/iam`). The roles and groups ship
with the code: `member` is what a paying user needs for their own hosts, workspaces, servers,
providers, tasks and API keys, and group `staff` holds `member` and `staff`. Who holds what is
data, and you manage it from the API's own binary:

```sh
uz-agent-api iam show EMAIL                         # groups, roles, and each permission with its source
uz-agent-api iam role | group                       # what there is
uz-agent-api iam grant EMAIL group staff
uz-agent-api iam grant EMAIL role member --until 2027-01-31
uz-agent-api iam revoke EMAIL role|group NAME
```

Every route names the permission it needs, next to its handler (`Api` in
`src/routes/access.rs`), and is checked before the handler runs. A route naming none has to
be on one of two short lists there, or the router won't build: `PUBLIC` (the health check,
signing up and logging in, OpenID Connect's discovery, keys, token and userinfo, Stripe's
webhook, and what a host calls with its own secret, so hosts keep running whatever their
owner holds) and `SIGNED_IN` (what any account may do: see it, pick a username, log out,
pay). A test walks the route table to keep it that way. Permissions are always over your own
things: `hosts.delete` deletes your hosts. `POST /servers/sync` writes the catalog everyone
shares, so it needs `catalog.sync`, which `member` hasn't got.

### Membership

Membership is role `member`, held for a while:

- **Trial:** a sign-up holds it for 7 days, once (a `user_roles` row with `until`, given by
  `trial`).
- **Paid:** each Stripe event for a subscription that's `active` or `trialing` moves `until` to
  the end of the period it paid for (given by `billing:stripe`); it never moves back. Paying
  during the trial starts the first period when the trial ends. Cancelling, or a renewal that
  doesn't pay, moves nothing, so it runs out where the last paid period ended.
- **Waived:** `membership.waived` (role `staff`, so group `staff`) holds `member` with no end.

When it runs out nothing is deleted and hosts keep calling home on their own secret; only the
routes behind `member`'s permissions answer 403, naming what's missing. To try that out on an
account, move its end: `uz-agent-api iam grant EMAIL role member --until 2000-01-01`.

## Ship it

`make deploy` builds the image at the latest push (origin/master), pushes it to the cluster's
registry and rolls `console/api` out at it, then checks `https://api.<host>/health`.
`make push` and `make rollout` do one half each. The `console` role of `uz kube sync` runs it;
`make deploy` at the top of the checkout ships the API, then the console.

## Migrations

Every `migrations/NNNN_name.sql` is built into the binary and applied in
order to every configured database. To add one, add the next numbered file;
that's all. Once applied, a file is never edited: a change is a new file.

They run on every start, and on their own:

```sh
uz-agent-api migrate            # or `make migrate`
uz-agent-api migrate --status   # or `make migrate-status`: applied and pending, per database
```

The `migrations` table is the ledger: each applied file with its checksum,
when, and which instance applied it. Instances that start together take
turns on a PostgreSQL advisory lock, so one applies what's pending and the
rest find it done. Each migration is its own transaction with a 60s
`lock_timeout`, so a failure stops at the last good one and the next start
carries on.

During a rolling deploy the old build keeps running on the new schema: a
build that finds newer migrations than it knows still starts. So a migration
only adds what the running build can do without, and anything to drop goes
in a later release. A build refuses to start if an applied file changed, or
the history otherwise doesn't match its own.

A database made by the earlier Alembic setup is adopted the first time:
everything up to its `alembic_version` goes in the ledger, and that table
is dropped.

The tests that need Postgres run against `make test-db` (podman, port
55433) and skip themselves without it.

## Code map

- `src/schema.rs` — every table's declared placement (`HashedOn` / `InheritsFrom` /
  `WholeSpace`), checked against the live schema at startup.
- `src/db.rs` — the shard registry: `virtual_shard`, the `shard_ranges` load/seed, and
  partition resolution.
- `src/store.rs` — row storage over the shards.
- `src/tasks.rs`, `src/server_tasks.rs` — the task engine and the server workflows.
- `../cloud/` — Hetzner and UpCloud clients (the `cloud` crate, shared with the autoscaler).
- `src/routes/` — the JSON API.
