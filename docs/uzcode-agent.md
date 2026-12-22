<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# uzcode agent

Messenger for chatting with AI agents.

- `lib/api` — Rust (axum) backend: accounts, API keys, servers and tasks. The console
  (`lib/console`, https://uzcode.ai) is its face.
- `lib/bot` — MCP server (Rust) that operates uzcode agent (wraps `lib/api` as tools for AI agents).

## Run locally

```sh
cd lib/api
UZCODE_AGENT_NODE_NAME=api-1 cargo run   # http://localhost:8000
```

See `lib/api/README.md` and `lib/bot/README.md` for details.

## MCP bot

`lib/bot` is an MCP server that lets an AI agent operate uzcode agent with an API key you make
in the console (`UZCODE_MCP_API_KEY`). It talks to the hosted API at `https://uzcode.ai/api` by default; set
`UZCODE_MCP_API_BASE_URLS` to point it at your own `lib/api` instead.

```sh
cd lib/bot && make install && uz-agent-mcp   # starts an MCP server over stdio
```

Add it to Claude Code:

```sh
claude mcp add uzcode -- uz-agent-mcp
```

See `lib/bot/README.md` for configuration and the full tool list.

## Container registry

`uz image push` and `uz image pull` (from `lib/uz`) push/pull container images to the registry. The registry host is only
reachable through the `shadow` bastion, so both commands open a local SSH tunnel before logging in.

```sh
# push a local image
uz image push myimage:latest

# pull an image, optionally stripping the registry host from the resulting tag
uz image pull myimage:latest
uz image pull --strip-host myimage:latest
```

Both commands read the registry password from `deploy/vault.yaml` of the current git
checkout (decrypted by uz itself, no ansible needed; the vault password is found the way
`ansible-vault` would find it) unless `REGISTRY_PASSWORD` is set (or `--vault-file` points
elsewhere), and require an SSH host entry (or DNS-resolvable name) for the bastion. Run `uz image push -h` for the
other settings; each has a matching environment variable.
