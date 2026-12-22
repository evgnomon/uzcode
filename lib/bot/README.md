<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# uz-agent-mcp

MCP server that operates uzcode agent: it wraps the `uz-agent-api` HTTP endpoints as MCP tools so an
AI agent can act as your uzcode agent account, with an API key you make in the console
(https://uzcode.ai).

Written in Rust on top of [`rmcp`](https://crates.io/crates/rmcp), the official MCP Rust SDK, and
served over stdio.

## Build

```sh
make build             # cargo build --profile release
make install           # install the binary to /usr/local/bin/uz-agent-mcp
```

`make install` honours `DESTDIR` (with a trailing slash) and `PREFIX`, e.g.
`make install PREFIX=$HOME/.local` to install to `~/.local/bin/uz-agent-mcp`.

## Run

Out of the box, `uz-agent-mcp` talks to the hosted service at `https://uzcode.ai/api`, so all
you need is an API key:

```sh
UZCODE_MCP_API_KEY=<your API key> uz-agent-mcp   # starts an MCP server over stdio
```

Running your own stack instead? Start it with `make up` from the repo root and point the bot at
both Caddy load balancers from `deploy/compose.yml`. Requests are spread round-robin over them,
failing over to the other if one can't be reached:

```sh
UZCODE_MCP_API_BASE_URLS=http://localhost:8430/api,http://localhost:8431/api uz-agent-mcp
```

Or set `UZCODE_MCP_API_BASE_URL` to pin it to a single address, such as a bare `uz-agent-api`
with no Caddy in front (see Configuration below).

## Configuration

Copy `.env.example` to `.env` and adjust as needed. The `.env` file is read from the working
directory, and anything already set in the environment wins over it.

- `UZCODE_MCP_API_BASE_URLS` — the Caddy load balancers to spread requests over, as a JSON
  array or a comma-separated list (default `["https://uzcode.ai/api"]`; for the local stack use
  `http://localhost:8430/api,http://localhost:8431/api`, matching `deploy/compose.yml`). Requests
  rotate over them, and one that can't reach an endpoint is retried against the next. This is the tier *above* Caddy's own load balancing: Caddy already
  spreads requests over `api-1`/`api-2`, but a client pinned to one Caddy goes down with it.
- `UZCODE_MCP_API_BASE_URL` — single-endpoint override. When set it *replaces* the list above,
  so the bot talks to exactly that one address.
- `UZCODE_MCP_API_KEY` — an API key made in the console, used as the default `X-API-Key` for
  tools that accept an `api_key` argument, so an agent tied to one uzcode agent account doesn't
  have to pass it on every call. An API key is the only way in: the bot has no login of its own.
- `UZCODE_MCP_REQUEST_TIMEOUT_SECONDS` — HTTP timeout for calls to `uz-agent-api` (default `10`).
- `UZCODE_MCP_API_VERIFY_SSL` — set to `false` to skip TLS verification for an `https://`
  endpoint behind a self-signed certificate (default `true`).
- `UZCODE_MCP_COMPOSE_FILE` — path to the compose file used by `ensure_running` /
  `logs_commands` (default `deploy/compose.yml` at the root of this checkout).
- `UZCODE_MCP_SSH_CONFIG_DIR` — where new servers' ssh config entries go (default
  `~/.ssh/config.d`).
- `UZCODE_MCP_SSH_PUBLIC_KEY` — the public key new servers get (default
  `~/.ssh/id_ed25519.pub`); its private half goes in their ssh config entries.
- `UZCODE_MCP_CONTAINER_CLI` — `podman` (default, uses `podman-compose`, matching
  `uz image push`/`uz image pull`) or `docker` (uses `docker compose`).

## Tools

- `me(api_key=None)` — look up the account (email, username) tied to an `api_key`.
- `logout(api_key=None)` — revoke an `api_key`.
- `create_api_key(permissions, label="", expires_at=None, api_key=None)` /
  `list_api_keys(api_key=None)` / `revoke_api_key(key_id, api_key=None)` — manage the
  caller's API keys. A key does only what it's given in `permissions` (e.g.
  `["hosts.enroll"]` for `uz daemon register`), and never more than its owner has.
- `health()` — check that uzcode agent is reachable, reporting every configured endpoint
  rather than just the next one in the rotation (so a single dead load balancer is visible
  instead of being silently failed over). Each reachable entry names the API node that
  answered it.
- `ensure_running()` — start uzcode agent locally via `deploy/compose.yml` (building images
  first) if it isn't already running (no-op otherwise).
- `stop()` — stop uzcode agent locally by tearing down the `deploy/compose.yml` stack.
- `reload()` — rebuild and recreate the stack to pick up code changes.
- `logs_commands()` — print the `podman-compose`/`docker compose` commands (with an
  absolute `-f` path, so they work from any directory) to follow logs for each service (and all
  of them combined).
- `set_provider_credentials(provider, credentials)` / `provider_credentials_status(provider)` /
  `delete_provider_credentials(provider)` / `list_provider_credentials()` — manage cloud
  provider credentials.
- `list_servers()` / `list_server_types()` / `get_server(server_id)` /
  `create_server(name, type, image="debian-13", ssh_keys=None, bastion=None, ssh_user=None)` /
  `write_ssh_config(server_id, bastion=None, ssh_user=None)` / `delete_server(server_id)` /
  `sync_servers()` / `list_catalog(provider=None, kind=None)` — manage servers.
- `list_tasks()` / `get_task(task_id)` — follow the background tasks that
  `create_server`/`delete_server` schedule.

New servers come with your ssh key already set up. `create_server` looks for
a key named `id_ed25519` in your provider account and uses it. If you don't
have one yet, it adds your local `~/.ssh/id_ed25519.pub` under that name for
you. Use a different key? Point `UZCODE_MCP_SSH_PUBLIC_KEY` at its `.pub`
file, e.g. `~/.ssh/work.pub`, and it goes by `work` in the provider account.

You don't even need the IP. Once the server is up, the bot drops an entry in
`~/.ssh/config.d/<name>` with the address, user (`root` unless you pass
`ssh_user`) and your `~/.ssh/id_ed25519` key (the private half of whatever
`UZCODE_MCP_SSH_PUBLIC_KEY` points at), so it's just:

```sh
ssh web-1
```

Want to go through a jump host? Ask for one, e.g. "create web-1 behind
shadow", and the agent passes `bastion="shadow"`, which becomes
`ProxyJump shadow` in the entry. Any `Host` you already have in your ssh
config works. Changed your mind later, or the entry didn't show up because
the session ended before the server was ready? `write_ssh_config` (re)writes
it, and `delete_server` cleans it up. The bot only touches files it wrote
itself, so your hand-made entries are safe. This needs
`Include config.d/*` in `~/.ssh/config`; set `UZCODE_MCP_SSH_CONFIG_DIR` to
write somewhere else.

New servers run Debian 13 unless you ask for something else.

Every tool that talks to the API accepts an optional `api_key` and falls back to
`UZCODE_MCP_API_KEY`. API failures come back as `{"error": ..., "status_code": ...}` rather
than failing the tool call.

## Add to Claude Code

```sh
claude mcp add uzcode -- uz-agent-mcp
```

Pass config as env vars with `-e` if not using `.env`, e.g. to point at a non-default API:

```sh
claude mcp add uzcode \
  -e UZCODE_MCP_API_BASE_URL=http://localhost:8000 \
  -- uz-agent-mcp
```

Verify it's registered and reachable with `claude mcp list`, then check `health` from
within a session. To remove it: `claude mcp remove uzcode`.

## Add to GitHub Copilot

In VS Code, Copilot Chat's agent mode picks up MCP servers from a workspace `.vscode/mcp.json`
(create it if it doesn't exist):

```json
{
  "servers": {
    "uz-agent-mcp": {
      "type": "stdio",
      "command": "uz-agent-mcp",
      "env": {
        "UZCODE_MCP_API_BASE_URL": "http://localhost:8000"
      }
    }
  }
}
```

(`env` is optional — omit it and use `.env` instead if you prefer.) VS Code shows a `Start`
codelens above the `uzcode` entry; click it, or run **MCP: List Servers** from the Command
Palette and start it from there. Restart/reload the server the same way after rebuilding, same as
the Claude Code workflow below.

For the [Copilot CLI](https://docs.github.com/copilot/how-tos/copilot-cli) (`copilot`):

```sh
copilot mcp add uzcode -- uz-agent-mcp
```

Add env vars with `--env` if not using `.env`:

```sh
copilot mcp add uzcode \
  --env UZCODE_MCP_API_BASE_URL=http://localhost:8000 \
  -- uz-agent-mcp
```

This writes to `~/.copilot/mcp-config.json` (user scope, available in every session). Verify with
`copilot mcp list` / `copilot mcp get uzcode`. To remove it: `copilot mcp remove uzcode`.

### Other MCP clients

For clients that read raw JSON config (e.g. `mcpServers` in a config file):

```json
{
  "mcpServers": {
    "uzcode": {
      "command": "uz-agent-mcp"
    }
  }
}
```

## Developing

- `src/server.rs` — the tool surface. Each `#[tool]` method's doc comment becomes the tool
  description shown to agents, so keep it accurate.
- `src/client.rs` — HTTP calls to `uz-agent-api`, including the round-robin/failover logic
  every call goes through (`Client::request`).
- `src/compose.rs` — the local `deploy/compose.yml` lifecycle behind `ensure_running`/`stop`/
  `reload`/`logs_commands`.
- `src/config.rs` — the `UZCODE_MCP_*` settings.
- `src/ssh.rs` — the `~/.ssh/config.d/<name>` entries written for new servers.

To add a new tool: add a method to `Client` for the endpoint, then add a `#[tool]` method to
`UzcodeServer` that calls it and hands the result to `answer` (or `acknowledge` for endpoints
with no body).

Make sure `uz-agent-api` is running locally (see Run above) so there's something to talk to.

### Try changes without a client

The server speaks JSON-RPC over stdio, so a handful of lines is enough to list the tools or call
one:

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"health","arguments":{}}}' \
  | cargo run --quiet
```

### Try changes through Claude Code

Clients spawn the installed `uz-agent-mcp` binary, so a change takes effect once it's rebuilt and
reinstalled (`make install`) and the server process is restarted:

- Run `/mcp` in Claude Code and reconnect `uzcode`, or restart the session.
- In VS Code Copilot Chat, use the `Restart` codelens above the `uzcode` entry in
  `.vscode/mcp.json` (or **MCP: List Servers** → restart from the Command Palette).
- In the Copilot CLI, start a new session (`copilot`); it spawns the server process fresh each
  session, so there's no separate restart step.

### Tests

```sh
make test    # cargo test
make lint    # cargo clippy --all-targets -- -D warnings
make fmt     # cargo fmt
```

The unit tests cover the retry/rotation rules, settings parsing, compose `ps` output parsing, and
that the full tool list is still exposed. Anything touching the network is validated manually
against a running `uz-agent-api`, covering both the success path and the error path (e.g.
call `me` with a bogus `api_key` and confirm you get back
`{"error": ..., "status_code": 401}` rather than a failed tool call).
