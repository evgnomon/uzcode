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
- `GET /environments` — the environments you have a grant in, each with its `id`, `name` and your
  `roles` there. A key sees the one it's for.

## Naming the environment

Provider credentials, servers, tasks, hosts, node groups, workspaces and API keys belong to an
environment ([ADR-0008](../../docs/adr/ADR-0008-no-environment-no-action.md)). Say which one in
front of the path, by its id or its name: `GET /environments/ada/hosts`,
`POST /environments/ada/auth/api-keys`. Everything below has such an address.

- One that doesn't exist, or that you have no grant in, is a `404`, the same for both, so nobody
  learns which environments there are.
- An API key works in the environment it was made in (`environment` in its answer) and is a `403` in
  any other.
- Hosts name none: a host calls with its own secret, and is in the environment it was enrolled in.

The addresses without one still work, and are about your first environment, the one that came with
your account. So far that's the only one anybody has. They go once the console and `uz` name theirs,
so write new things against the long ones.

What has no environment: logging in and out, your account and its admin passkeys, the work board
(until each environment has one of its own) and `POST /servers/sync`, which staff call at that
address alone.

Errors are `{"detail": "..."}`; a request that fails validation is a 422 whose
`detail` is a list of `{type, loc, msg}`, and one the caller hasn't the permission for is a
403 that names it: `{"detail": "...", "missing": "hosts.enroll"}`.

## Providers, servers and tasks

- `PUT|GET|DELETE /providers/{provider}/credentials`, `GET /providers/credentials` — the
  environment's provider credentials (`hetzner`, `upcloud`), encrypted at rest.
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
  registering again in the same environment keeps its row and gets a new secret.
- `POST /hosts/heartbeat` — `Authorization: Bearer <secret>`,
  `{ "version", "uptime_seconds", "modules": [{ "name", "status", "detail"? }] }`.
  A `401` means the host was removed, and the daemon stops calling.
- `GET /hosts?q=&state=all|online|offline|failing&sort=name|quiet&limit=50&offset=0` — a
  page of the user's hosts (at most 200), each `online` while it called within three
  heartbeats and `failing` when online with a module in error. `q` matches the name, OS,
  version and address. The answer has the `total` over all pages and `counts` per state for
  the search, so the console never needs every host at once.
- `DELETE /hosts/{id}` — forget a host; it stops calling home.

Enrollment tokens and secrets are minted with the environment's shard in front, so `host_enrollments`
and `hosts` live with the environment. Only their hashes are kept.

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
  They call the API straight from the browser, so it is always an allowed origin. Cookies are `Secure` once it is `https://`.
- `UZCODE_AGENT_COOKIE_DOMAIN` — the domain the session cookie is set for, e.g. `uzcode.ai`,
  so the console's own server sees it too.
- `UZCODE_AGENT_PUBLIC_URL` — where the API is for the world, e.g. `https://api.uzcode.ai`:
  IAM sends logins back to its `/auth/callback`.
- `UZCODE_AGENT_IAM_URL` — the company's own IAM, where identities live and log in, e.g.
  `https://iam.clusterlean.com` for uzcode.ai (the console's kube role sets it from `iam_host`).
  Unset, it's `https://iam.<the console's domain>` for an `https://` console, never ours,
  else `http://localhost:8100` (`make -C lib/iam run`).
- `UZCODE_AGENT_IAM_CLIENT_ID` (default `uzcode-console`), `_IAM_CLIENT_SECRET` — the OpenID
  Connect client the API is at IAM. IAM's client file for it says `"anyone": true` (a new
  identity sees its account), `"starts_trial": true`, `"subjects": true` (the API asks what
  an identity holds) and the callback in `redirect_uris`. The console's kube role keeps both.
- `UZCODE_AGENT_IAM_CACHE_SECONDS` — how long what IAM says an identity holds is kept, default
  60: how long a grant taken away may still count here.
- `UZCODE_AGENT_FORGEJO_URL`, `_FORGEJO_TOKEN` — the forge whose issues work packages label with
  their state (#224): `work:<state>`, never a comment, nothing read back. The
  console's kube role sets both on a cluster with `forgejo_host`, the token being the
  Forgejo account `uz-work`'s (`write:issue` only). Unset, nothing is labelled.
- `UZCODE_AGENT_SMTP_HOST`, `_SMTP_PORT` (default 465), `_SMTP_USER`, `_SMTP_PASSWORD` — the mail
  account the board's one mail goes out from: a parked package, with its question, to the person
  who approved it. The console's kube role sets them from its `console_smtp_*`. Unset, nothing is
  mailed, and the question waits on the board.
- `UZCODE_AGENT_FORGEJO_DRIVE_TOKEN`, `_FORGEJO_MERGE_TOKEN` — drive's own account on that forge
  (`uz-drive`), and `uz-work`'s token for repositories, both `write:repository`: a package's work
  arrives as a pull request, merged on the package's approval once its checks pass. The console's kube role sets
  both. Unset, drive has nothing to push with and takes no packages.
- `UZCODE_AGENT_FORGEJO_ISSUE_TOKEN` — `uz-drive`'s token for issues (`write:issue` only), which
  stays in the API: `POST /work/{key}/issues` files one and `/issues/comment` says something on one,
  for the uz on that package, with a link to it. The same role sets it. Unset, drive writes on no issue.
- `UZCODE_AGENT_IAM_CLI_CLIENTS` (default `uz-work,uz-kube`) — the public clients of programs on
  people's own machines whose access tokens count too: `uz work`'s and `uz kube login`'s. The
  second asks `POST /kube/login`, which only carries it to the cluster's token signer.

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

The API keeps no accounts: identities, passwords, roles and groups are IAM's
(iam.clusterlean.com, `lib/iam`, ADR-0003). Each identity that logs in gets a row in `users`
with its id, email and username as IAM says them, which is what every other row's `user_id`
points at.

- `GET /auth/login?next=/hosts` (`&signup=1` for IAM's sign up first) — off to IAM, as the
  client `uzcode-console`, with PKCE.
- `GET /auth/callback` — IAM's way back: the code is swapped for an ID token, checked against
  IAM's keys, and the browser gets the `uz_session` cookie, a session good for 30 days, and
  goes on to `next` on the console.
- `POST /auth/logout` — ends the session; `{next}` is where the browser ends IAM's too.
- `GET /account` — who's looking (`user` is null for nobody), their membership
  (`{state: trial|paid|waived|none, until}`, IAM's word) and what they may do.
- `GET /auth/membership?next=/account` — off to IAM's membership page, where people pay, and
  back to `next` on the console.

`X-API-Key` works everywhere the cookie does, and so does an access token IAM made out to
`uzcode-console` (`Authorization: Bearer`), which may do what it carries. An unsafe request
with an `Origin` from a page the API doesn't know is turned away (403).

## Who may do what

A new identity gets nothing by default. What it may do comes from roles, which it holds directly
(maybe until a set time), and from groups it's in (ADR-0003, `lib/iam`). The roles and groups ship
with the code: `member` is what a paying user needs for their own hosts, workspaces, servers,
providers, tasks and API keys, and group `staff` holds `member` and `staff`. Who holds what is
data at IAM, and you manage it there: `uz iam show EMAIL`, `grant`, `revoke` from the mesh, after
a passkey touch (`uz-iam iam ...` in IAM's pod is the break-glass way). What a
session or an API key may do here is what IAM says the identity holds now
(`/oauth/subjects/{id}`), kept for `UZCODE_AGENT_IAM_CACHE_SECONDS`; an API key carries no more
than what was chosen for it.

Every route names the permission it needs, next to its handler (`Api` in
`src/routes/access.rs`), and is checked before the handler runs. A route naming none has to
be on one of two short lists there, or the router won't build: `PUBLIC` (the health check, the version,
logging in at IAM and back, the keys the clusters check admin shells' tokens with, and what a host calls with its own secret, so hosts keep running whatever their
owner holds) and `SIGNED_IN` (what any account may do: see it, log out, list its environments). A route
that names a permission gets its address under `/environments/{environment}` by itself, unless it's on
a third list, `WITHOUT_ENVIRONMENT`. Tests walk the route table to keep it that way, one of them as
people with no grant in the environment: a 404 on every one. Permissions are always over your own
things: `hosts.delete` deletes your hosts. `POST /servers/sync` writes the catalog everyone
shares, so it needs `catalog.sync`, which `member` hasn't got. It's staff's only, so the edge
keeps it off the internet (a 404 on `api.<host>`) and serves it on `api.<host>:8443` to the mesh
alone, through the bastion (ADR-0001's `staff` zone); every call to it, let through or not, is a
line under the `audit` target in the log. A session carries it only for 12 hours after a passkey
touch at IAM: its login has to come with one (`/auth/login?passkey=1`, which the console's
hosts page sends staff to), else the 403 says `"passkey": true`. An API key never carries it,
nor `iam.manage`.

### Membership

Membership is role `member`, held for a while:

- **Trial:** 7 days from signing up at IAM, given by IAM at the identity's first login to
  uzcode.ai (`starts_trial`), once.
- **Paid:** at IAM (https://iam.clusterlean.com/membership, `lib/iam`): each period paid moves
  `until` to its end (given by `billing:stripe`); it never moves back. Paying during the trial
  starts the first period when the trial ends. Cancelling, or a renewal that doesn't pay,
  moves nothing, so it runs out where the last paid period ended.
- **Waived:** `membership.waived` (role `staff`, so group `staff`) holds `member` with no end.

When it runs out nothing is deleted and hosts keep calling home on their own secret; only the
routes behind `member`'s permissions answer 403, naming what's missing. To try that out on an
account, move its end at IAM: `uz-iam iam grant EMAIL role member --until 2000-01-01`.

## Ship it

`make deploy` builds the image at the latest push (origin/master), pushes it to the cluster's
registry and rolls `console/api` out at it, then waits until
`https://api.<host>/version` says that one is live. Anyone may ask it: `{"version":"0.4.15-63-gc03ec057"}`,
the release and the commit, and nothing else.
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
55433) and skip themselves without it. The ones for drive's pull requests
also take `make test-forge`, a real Forgejo (podman, port 55434), and the one
where uz itself drives a package there a built uz (`make -C ../uz`). A
`make test-db-stop test-forge-stop` clears both away.

## Code map

- `src/schema.rs` — every table's declared placement (`HashedOn` / `InheritsFrom` /
  `WholeSpace`), checked against the live schema at startup.
- `src/db.rs` — the shard registry: `virtual_shard`, the `shard_ranges` load/seed, and
  partition resolution.
- `src/environment.rs` — an environment's id, which the store takes for everything in one.
- `src/routes/access.rs` — every route's permission and environment, checked before its handler.
- `src/store.rs` — row storage over the shards.
- `src/tasks.rs`, `src/server_tasks.rs` — the task engine and the server workflows.
- `src/work_forge.rs` — drive's own forge account: let into the repositories a package names, a
  pull request for its work, merged on its approval, or when it's accepted if it still waits; and
  what drive writes on issues there.
- `src/work.rs`, `src/routes/work.rs`, `src/work_reflect.rs` — work packages (ADR-0005): the
  store and its state machine, the `/work` routes, and the labels on linked Forgejo issues. Several
  uz may run as drive at a time, each naming itself in the `X-Uz-Worker` header.
  `src/work_mail.rs`: the one mail, a parked package to who approved it.
  `src/work/projects.rs`: the packages for one result, a package's parts, and the score that says
  which project goes first. `src/work/needs.rs`: what a package needs, what each uz has, and who waits for what.
  `src/work/hold.rs`: a package that waits until a set time.
  `src/work/documents.rs`: the reports and plans a package hands in, each delivery kept as it was
  (`POST /work/{key}/documents`, `GET /work/{key}/documents/{version}` and its `/files/{name}`).
  `src/work/alive.rs`: the uz on a package saying it still is, and taking back the packages of those gone silent.
  `src/work/budgets.rs`: what a package may use before it's parked, what its turns used, and the
  limit for a day.
- `../cloud/` — Hetzner and UpCloud clients (the `cloud` crate, shared with the autoscaler).
- `src/routes/` — the JSON API.
