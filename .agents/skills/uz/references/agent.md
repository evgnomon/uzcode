# uz agent

`uz` with no command is the coding agent. `uz agent` is its settings and
servers, all kept in `~/.config/uzcode/agent.yaml`.

Inside a session, use the `chat` and `skill` tools rather than these
commands: they act on the running session. The commands below change what
new sessions start with.

```bash
uz agent model                           # the models of every provider with a key
uz agent model opus                      # start new sessions on it (number, part of an id, or id)
uz agent model-update                    # fetch the providers' model lists again
uz agent effort high                     # minimal, low, medium, high, xhigh or max
uz agent skill                           # the skills, the ones on marked
uz agent skill uz -agent-browser         # turn on, turn off; none for all off
uz agent usage                           # OpenRouter credits, Claude subscription windows
uz agent login claude | copilot          # interactive: give it to the user
uz agent session                         # pick a saved session (date, dir, first line) and carry on in it
uz agent session 2 | NAME                # the 2nd newest, or by name; no terminal: lists them
uz agent import [FILE]                   # carry on from an exported conversation
uz agent serve [--listen ADDR]           # uz in a web page on 127.0.0.1:4777 (keeps running)
uz agent api                             # the HTTP backend (keeps running); migrate [--status]
uz agent mcp                             # the MCP server, on stdin/stdout
uz --remote [--listen ADDR] [--new-url]  # headless agent on 0.0.0.0:4778 (else next free port), prints a uz:// pairing URL (keeps running)
uz --tui [URL]                           # the chat for remotes: pairs with URL once; a terminal UI, give it to the user
```

`uz --remote` runs each session as a uz of its own; every paired TUI sees and
types into all of them. The URL pairs any number of TUIs till `--new-url`.
`uz --tui` needs a terminal: the agent can't drive it.

`compact`, `status`, `export`, `rewind`, `exit` only mean something typed at
a uz prompt.

`serve`, `api`, `mcp` and `uz --remote` don't end: `background: true`.

`uz agent mcp` is a server for other agents (Claude Code, Cursor, ...; see
`docs/coding-agents.md`). uz itself is no MCP client: it has no setting to
add an MCP server to, and works with its own tools and commands.

Flags of uz itself: `--ask`, `--output`, `--commands`, `--no-shell`,
`--long-cache`, `--no-subagents`, `--subagent-model`, `--subagent-effort`,
`--parallel`/`--exa`/`--duckduckgo`, and `--drive` with its own (see
`work.md`); each also `UZ_<FLAG>` or under `uz:` in `config.yaml`. `provider:`, `model:` and `effort:` in
agent.yaml (or `UZ_PROVIDER`, `UZ_MODEL`, `UZ_EFFORT`) pick the start.

A model more than one provider serves comes from the provider named after
it (`uz agent model opus copilot`), else the one `model_providers:` in
agent.yaml pins it to (`{claude-opus-5.5: copilot}`), else the first of
`provider_order:` (`[claude, copilot, openrouter]`, or
`UZ_PROVIDER_ORDER`/`--provider-order` for one run) that has it, else the
session's provider. The subagent tiers (`fast`, `balanced`, `strong`)
follow the same order. `uz agent model --sub` shows what each kind runs on.
`model_aliases:` in agent.yaml says what a name means, followed through
other aliases (`{opus: claude-opus, claude-opus: claude-opus-5.5}`),
wherever a model is named, including the keys of `model_providers:`.
A name without a version, after aliases, is the newest of its family any
provider serves (`opus`, `claude-opus` → the newest `claude-opus-X.Y`). The
model lists are cached a day in `~/.cache/uzcode/models.json`;
`uz agent model-update` fetches them now.

Each kind of subagent can have its own model: `uz agent model --sub
edit=opus explore=haiku` saves them as `subagent_models:` in agent.yaml
(`edit=default` takes one out). A kind's own wins over `subagent_model:`
and `UZ_SUBAGENT_MODEL`; `UZ_SUBAGENT_MODEL_<KIND>` wins over it.
