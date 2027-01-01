<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# uz

The top level `uzcode` command. `uz` itself holds no subcommand logic: like
`git`, it looks up `uz-<name>` and hands the process over to it, so a new
subcommand is added by dropping a `uz-<name>` executable next to `uz` or
anywhere on `PATH`.

```sh
uz                     # talk to the coding agent
uz help                # list the uz-* commands found on PATH
uz secret gen          # runs uz-secret gen
```

This crate ships the dispatcher, the two file encryption subcommands, which
replace the former `boom` shell script, and `uz sync`, the machine
configurator, `uz image push`/`uz image pull`, which move container images through
the registry behind the bastion, and `uz secret`, which generates secrets,
manages the ansible-vault secret stores and, with `uz secret cert`, your
certificates and trust.
The last two replace the former `lib/pylib` Python package.

It also ships the command groups — `uz image`, `uz secret cert`,
`uz deb`, `uz db`, `uz net`, `uz daemon`, `uz vm`, `uz new`
and `uz agent` — which gather
every tool in `lib/` under one command; see [Command groups](#command-groups).

## Talking to uz

Run `uz` on its own and you get a prompt: it's a small coding agent. Tell it
what you want, and it looks around, runs commands and edits files in the
current directory for you, straight away, without stopping to ask. If you'd
rather okay deletions and risky commands (a `git push`, a deploy) first,
start it with `uz --ask` (or set `UZ_ASK=1`, or `ask: true` under `uz:` in
your config). Slow builds and servers don't freeze it either: a command
still going after its timeout keeps running as a job the agent checks on
and stops by itself. It runs DeepSeek V4.1 Flash with high reasoning effort
unless you pick something else. You see the commands it runs and its
answers, not the commands' raw output; `uz --output` shows that too.
Each command shows up as a few words on what it does, like `· list the rust
files`, so the screen reads like a story instead of a wall of flags; anything
it asks you to okay still shows in full, and `uz --commands` shows every
command line as it is.
Type a command like `ls -al` or `git status` and it just runs on your
terminal, like in a shell (`cd` and your bash aliases and functions too), with
the same confirmations. You can tell before you hit Enter: the program is
highlighted when the line will run. Want to say `make it faster` to the model
instead? Start the line with a space and it goes to the model. Rather talk to the model every
time? `uz --no-shell` (or `UZ_NO_SHELL=1`) sends every line to it.
Up and Down bring back what you typed before, in uz or in bash, even in an earlier session,
and Ctrl-R finds it in a colourful fuzzy picker, just like fzf in bash. Changed your mind while it
works? Esc or Ctrl-C stops it, and whatever it was running, and you're back at
the prompt; Ctrl-C at the prompt leaves uz.
No OpenRouter key yet? No problem: `uz` starts anyway with the AI off, and
every line you type just runs in bash. Set the key whenever you like and
the model is there next time.

The providers and their keys live in `~/.config/uzcode/agent.yaml`, not in
the environment:

```yaml
# ~/.config/uzcode/agent.yaml
providers:
  openrouter:
    api_key: sk-or-...                        # https://openrouter.ai/keys
  groq:                                       # any OpenAI-compatible API
    base_url: https://api.groq.com/openai/v1
    api_key: gsk_...
    models: [llama-3.3-70b-versatile]         # offered first; optional
  local:
    base_url: http://localhost:11434/v1       # no key needed
```

Each entry is one provider, named by its key. Anything that speaks OpenAI's
chat completions is one entry away: give it a `base_url` (and an `api_key`
unless it takes none), and `uz` sends to `<base_url>/chat/completions` and
lists `<base_url>/models`. `kind` says how to talk to it when the name
doesn't: `openai` (the default), `openrouter`, `claude` or `copilot`, so a
second OpenRouter key is `work: {kind: openrouter, api_key: ...}`. The rest
is optional: `models` puts some first, `default_model` is the one to start
on, `list_models: false` offers only `models`, and `headers` adds HTTP
headers. The file holds keys: keep it out of a public repository.

```sh
uz                                            # Ctrl-D or uz agent exit to leave
uz --ask                                      # confirm deletions and risky commands
uz --output                                   # also show what the commands print
uz --commands                                 # show command lines, not their titles
uz --no-shell                                 # every line goes to the model
uz --long-cache                               # keep Claude's prompt cache an hour
UZ_MODEL=openai/gpt-5 uz                      # another model, just this once
```

Which provider and model a session starts on, and how hard it thinks, sit
beside `providers:` in the same file; `UZ_PROVIDER`, `UZ_MODEL` and
`UZ_EFFORT` override them for one run:

```yaml
provider: openrouter                          # else the first with a key
model: z-ai/glm-5.3-flash                     # uz agent model sets these two
effort: medium                                # low, medium or high reasoning
```

Have a Claude Pro or Max subscription instead? `uz agent login claude` opens
Claude's login, takes the code the page shows, and saves a year-long,
inference-only token as the `claude` provider's `api_key` in `agent.yaml`
(`--print` shows the token instead, `--name work` saves it under another
name). Got GitHub Copilot? `uz agent login copilot` shows a short code to
type on github.com and saves the token as the `copilot` provider's; `uz`
then lists the chat models your Copilot plan offers.

Set as many of these as you like: `uz agent model` shows the models of every provider
you have a key for, all in one list, and you can switch between them in the
middle of a conversation. When a model is on more than one, say Opus on both
OpenRouter and your Claude subscription, each gets its own line with the
provider beside it, and `uz agent model opus claude` (or the number) picks the one you
want. `uz` starts on the first provider in the file that has a key;
`provider: claude` (or any provider's name) picks another. `uz agent usage` shows how much of
the subscription's 5-hour and weekly windows you have used, next to the
OpenRouter spend when both keys are set.

With several providers, you can say which one a model should come from
when more than one has it. List the providers you'd rather use in order,
and pin the odd model to one of them:

```yaml
provider_order: [claude, copilot, openrouter] # the first that has the model wins
model_providers:                              # these always come from here
  claude-opus-5.5: copilot
  glm-5.3: openrouter
```

That goes for everything that picks a model by name: `uz agent model opus`,
the model a session starts on, and the subagents' `fast`, `balanced` and
`strong`, which otherwise stay on the provider you're chatting on. Names
match however a provider spells them, so `claude-opus-5.5` is also
Copilot's `claude-opus-5-5`. A provider named after the model
(`uz agent model opus openrouter`) still wins over all of it, and
`--provider-order claude,openrouter` (or `UZ_PROVIDER_ORDER`) tries another
order for one run. A pin `uz` can't follow, say to a provider without a key,
is mentioned when the session starts and the order is used instead.

And you can say what you mean by a name. An alias can point to another
one, so `opus` means `claude-opus`, and `claude-opus` means whichever Opus
is newest. When a new one comes out, you change one line:

```yaml
model_aliases:
  opus: claude-opus
  claude-opus: claude-opus-5.5
  sonnet: claude-sonnet-5.5
  glm: glm-5.3
```

Aliases work wherever you name a model: `uz agent model opus`,
`model:` and `UZ_MODEL`, the subagents' models, and the keys of
`model_providers:`, so `opus: copilot` pins whatever `opus` means right
now. An alias that loops or names a model no provider has is mentioned
when the session starts.

You often don't need an alias at all. A name without a version is
the newest of that family any of your providers serves: `opus` and
`claude-opus` are the newest Claude Opus, `glm` the newest GLM, and
`claude-opus-4.7` is just that one. The model lists behind this are kept in
`~/.cache/uzcode/models.json` and fetched again once they're a day old
(or right away with `uz agent model-update`); if a provider can't be
reached, yesterday's list still works.

`uz` hands work to subagents: `explore` and `run` on a fast model,
`research`, `edit` and `try` on a balanced one. `try` is for trial and
error, the kind of work that fills a context with dead ends: it gets a
short brief, iterates in a throwaway git worktree of your tree (dated in
your `uz try` directory), and brings back only what worked, a line on what
didn't, and the change as a patch the agent applies. Your session stays
small and sharp, and you pay for the attempts once instead of on every turn
after. `uz agent model --sub opus` puts them all on one, and each kind can
have its own:

```sh
uz agent model --sub edit=opus explore=haiku  # saved as subagent_models: in agent.yaml
uz agent model --sub edit=default             # back to edit's own
uz agent model --sub                          # what each one runs on now
```

A kind's own model wins over the one for all of them, and
`UZ_SUBAGENT_MODEL_EDIT` (or `--subagent-model-edit`) over both, for one run.

One command everywhere: `uz agent model`. Typed at a session's prompt it
switches that session — `uz agent model` picks one in the picker, `uz agent
model opus claude` goes straight to it — and saves the choice as `provider:`
and `model:` in `agent.yaml`, so the sessions you start after
follow it. The other `uz` processes running on the machine keep their model
until you say so in them. Typed in a shell instead, with no model named it
lists the models, marking the one a new `uz` starts on, and naming one saves
it.

Every flag can be set three ways, so you can make your favourite the
default: on the command line, as a `UZ_` environment variable, or under
`uz:` in your `config.yaml`. The command line wins, then the environment,
then the config, and `0`, `false`, `no` or `off` turns a flag back off:

```sh
uz --no-shell                                 # just this once
export UZ_NO_SHELL=1                          # this shell and what it starts
```

```yaml
# ~/.config/uzcode/config.yaml
uz:
  no_shell: true                              # every time
```

### Running uzcode yourself

uz comes set up for uzcode.ai and git.clusterlean.com, so there's nothing
to do if that suits you. Got a fork, a forge or a console of your own?
Point uz at it, the same three ways:

```yaml
# ~/.config/uzcode/config.yaml, all optional; these are the defaults
uz:
  uzcode_site: https://uzcode.ai              # the console, where you sign in
  uzcode_api: https://api.uzcode.ai           # its API; without it, api. on your uzcode_site
  uzcode_repo: https://git.clusterlean.com/uzcode/uzcode   # a Forgejo repository
  uzcode_mirror: evgnomon/uzcode              # a GitHub repository
  uzcode_image: git.clusterlean.com/uzcode/uzcode-base:latest
  uzcode_archive: https://archive.uzcode.ai/debian
```

`uzcode_repo` is where hosts and new nodes download uzcoded from (its
releases, or the builds `uz daemon publish` puts in its package registry),
and what the `uzcode` role of `uz sync` clones. `uzcode_mirror` is where
`uz daemon publish` keeps its copies for when your forge is down,
`uzcode_image` what `uz ws up` runs when your cluster has no
`registry_host`, and `uzcode_archive` the apt repository `uz sync` adds
(signed with the key uz ships).

On the command line they go before the command, and `UZ_UZCODE_REPO` and
friends work too:

```sh
uz --uzcode-repo https://git.example.com/ada/uzcode daemon install cave
```

What runs in your cluster has its own names in `kube.yaml`:
`console_host`, `iam_host`, `forgejo_host`, `registry_host`, `mail_host`
and the rest (`uz kube sync -h`). `uz kube sync` tells the autoscaler and
the console's API about your `uzcode_repo` as well.

The links on the console and the sign-in pages follow those names, so your
people stay with you: work packages open on your `forgejo_host`, "Source on
..." is your `uzcode_repo`, and the sign-in pages go to your `console_host`.
One thing only you can write is your privacy notice. Tell the console where it
is, or your people get the one of uzcode.ai:

```sh
uz kube sync -t console -e console_privacy_url=https://example.com/privacy
```

It runs on GLM 5.3 Flash, which is quick, cheap and good at everyday
work, and stays on one model for the whole session: each line is a single
request, so replies start fast. Want another? Type `uz agent model` and pick one in
the picker (Esc keeps what you have), or go straight to one with `uz agent model opus`. A
name that fits several, like `uz agent model claude`, opens the picker filtered by it. The
new model gets the whole conversation and carries on from there, even on
another provider. `model:` in `agent.yaml` sets the one to start on.

The lists of models are kept in `~/.cache/uzcode/models.json`, so starting
`uz` does not wait on the providers. A new model not showing up? `uz agent model-update`
fetches the lists again.

The model can do the same itself with the `chat` tool: `chat model
<name>` switches, `chat model` lists, and `chat clear` clears the screen and
the context; `chat exit` leaves uz. It only does this when you ask.

While it works, the line under the spinner tells you how it's doing:
`· opus-5.5 on Claude · 113k ctx, 11% · 1.2k new, 771 out`. That's how
big the conversation is and how full the model's window, then what the
last request read at full price (or wrote to the cache) and what came out.
A small "new" means the cache is doing its job; a big jump means it missed.

Wondering where things stand? Type `uz agent status` and it tells you the
model, the effort and whether it asks before running things, then how much
of the model's context the conversation has taken: how many messages there are, about how many tokens
they make (an estimate until the model has counted them), what the last
turn took in tokens — how many went in, how many were cached, how many
came out — and how full the model's context window is. It also tells
you how much of everything the session sent was read from the provider's
cache, which costs about a tenth of fresh input.

uz tries hard to keep that share high. Claude models get cache markers on
the system prompt and the last two places a request ended, so each request
pays full price only for what is new. OpenRouter and OpenAI get a
`prompt_cache_key` per session, which keeps your requests on the server that
has your prompt cached. AGENTS.md files picked up halfway through a session
are given to the model where it is reading, not by rewriting the system
prompt, which would throw the whole cache away. Claude's cache lasts five
minutes, so if you often stop to think for longer, `uz --long-cache` (or
`long_cache: true` under `uz:`) keeps it for an hour. Writing to it then
costs a bit more, and reading from it costs the same tenth.
`uz agent compact` cuts old tool output and sums up the earlier
conversation, and `uz agent exit` (or `uz agent quit`) leaves uz.

Want it to think harder, or answer faster? `uz agent effort` picks how
hard the model thinks: `minimal`, `low`, `medium`, `high`, `xhigh` or `max`.
`uz agent effort xhigh` goes straight there. It sticks for this session and
is saved as `effort:` in `agent.yaml` for the next ones. It works on
OpenRouter, a Claude subscription and Copilot alike; uz translates the level
to what each one understands.

Got a way of working you want the model to follow? Put it in a skill: a
directory with a `SKILL.md` in it, the same layout other agents use, in
`.agents/skills` of your project or in `~/.agents/skills` for every project.
`uz agent skill` shows them in the picker; Enter turns one on or off, and
Tab picks a few at once, as many skills can be on together.
`uz agent skill review -deploy` turns `review` on and `deploy` off straight
away, and `uz agent skill none` turns them all off. The ones on go into the
model's instructions and are saved as `skills:` in `agent.yaml` for the
next sessions. Typed in a shell, `uz agent skill` opens the same picker and
picks the skills new sessions start with. The model has a `skill` tool of
its own too, so "use the review skill" just works, and it turns one on by
itself when your task is what the skill is for.

Need to stop for the day, or pick a conversation up on another terminal?
`uz agent export` writes it to a file in `~/.local/state/uzcode/sessions`
(or `uz agent export notes.json` to put it where you like), and `uz agent
import` in a shell starts uz right where you left off, with the picker
showing your saved conversations and how each began. Typed at a uz prompt,
`uz agent import` swaps the current conversation for the saved one.

Took a wrong turn? `uz agent rewind` lets you pick one of the lines you
typed and takes the conversation back to just before it, with that line
waiting at the prompt so you can say it differently. `uz agent rewind 2`
goes back two lines without the picker. It forgets what the model did
since, but doesn't undo it: changed files stay changed, so `git` is your
friend there.

Rather talk than type? Hold Space at an empty prompt and say it: it
listens while you hold, and when you let go what you said is written out and
sent, just as if you had typed it. A quick tap still types a space, and any
other key while it listens cancels. It records from PulseAudio or PipeWire,
whichever you run, and OpenRouter turns your voice into text with the same key.
It transcribes with MAI-Transcribe 2, the best of the engines at a short
command and a tenth of GPT-4o Transcribe's price, and sends the names of your
repositories and commands along as words to expect, so `kubectl`, `fzf` and
`uzcode` come out right; word by word rather than as a block, so a word the
engine is unsure of, or a recording that was only a knock, is dropped instead
of sent:

```yaml
# ~/.config/uzcode/agent.yaml
voice:
  model: openai/gpt-transcribe                # MAI-Transcribe 2 unless you pick another
  language: de                                # the language your locale is in, if unset
  terms: [idempotent, nexus, syllabub]        # words to expect, on top of the ones it finds
  # terms: false                              # send none of them
```

It can look things up on the web too, so it isn't stuck with what the model
knew when it was trained. It searches DuckDuckGo, no key needed, or
Parallel or Exa if you have a key, which tend to find better pages for a
model to read (Parallel first when both are there; `uz --exa` or
`uz --duckduckgo` picks one); and it reads pages; with a Cloudflare account it reads them
rendered in a real browser, so pages built by JavaScript come through as
clean markdown instead of an empty shell:

```yaml
# ~/.config/uzcode/agent.yaml, all optional
search:
  parallel: {api_key: ...}                    # https://parallel.ai
  exa: {api_key: ...}                         # https://exa.ai
fetch:
  cloudflare:                                 # render pages first
    account_id: ...
    api_token: ...                            # with Browser Rendering: Edit
```

`uz -h` (or `uz help`) lists the commands.

### uz on another machine, from your own: `uz --remote` and `uz --tui`

Want uz working on a beefy box, a VM or a server while you chat from your
laptop? Start it there as a headless agent:

```sh
uz --remote                       # listens on 0.0.0.0:4778; --listen ADDR for another
```

Run it again, in another directory or with other flags, and the next one
takes the next free port (4779, 4780, ...): each port is a remote of its own,
with its own URL, and one TUI can have them all.

It prints a URL. Hand that to `uz --tui` wherever you are, the same machine
or another:

```sh
uz --tui 'uz://box:4778/?pair=...&fp=...'
```

That pairs them once, with certificates both ways: the TUI pins the remote's
certificate from the URL, and the remote remembers the TUI's. From then on a
plain `uz --tui` connects to every remote you paired, by itself, and comes
back when one restarts. The URL pairs as many TUIs as you like (yours, your
teammates') until `uz --remote --new-url` makes a fresh one; the TUIs paired
before stay known.

The TUI is just the chat: sessions are tabs on the left, and each one is a
whole uz on its remote, doing everything uz does there. Ctrl-T opens a
session and asks which remote it goes on (or lets you paste a new URL),
Enter sends, Esc stops the model, Ctrl-L clears the session and its context
just as it does in uz, Alt-Up/Down switches tabs, Ctrl-D (or Ctrl-W)
closes a session and Ctrl-Q leaves the TUI. Sessions keep going on the remote when you
leave, and everyone paired sees them all and can type into them, like tmux.
The remote keeps its keys in `~/.local/state/uzcode/remote/<port>`, the TUI in
`~/.local/state/uzcode/tui`, and the TUI's remotes are in `remotes.yaml` in
your config.

## Encrypting files

```sh
uz secret encrypt secrets.txt        # -> secrets.txt.asc, secrets.txt removed
uz secret decrypt secrets.txt.asc    # -> secrets.txt, the .asc kept
uz secret decrypt -c secrets.txt.asc # print the plaintext instead of writing it
```

Both commands prompt for the password on the terminal and never echo it.

* `-f` overwrites an existing output file; without it an existing file is an
  error.
* `uz secret encrypt` decrypts its own output and compares it against the input before
  it removes the original, so a failed encryption never costs the plaintext.
* `uz secret decrypt` accepts only `.asc` files and leaves the encrypted copy in place.
* Output files are written through a temporary sibling and renamed, with mode
  `0600`, so an interrupted run cannot leave a half-written file behind.

### File format

The `.asc` file is exactly what `openssl enc -aes-256-cbc -pbkdf2 -salt -a`
produces — an 8-byte salt behind a `Salted__` magic, AES-256-CBC with PKCS#7
padding, base64 wrapped at 64 columns — so `openssl` remains a usable fallback:

```sh
openssl enc -d -aes-256-cbc -pbkdf2 -a -in secrets.txt.asc
```

`uz secret decrypt` also opens files written with the pre-OpenSSL-3.0 MD5 key
derivation, and says so when it does; re-encrypting upgrades them.

## Configuring the machine

`uz sync` configures the local machine — Apt sources and packages,
extrepo repositories, dotfiles, git checkouts, toolchains, desktop settings —
without Python or Ansible. Independent tasks run in parallel. All it needs
is uz itself: install the .deb or drop in the binary and run `uz sync`, no
checkout required.

Out of the box it only touches what uz itself needs: `~/.local/bin` and the
`~/.config/uzcode` link. Everything else
is yours to switch on, by role, task id or glob, in the `sync` list of your
config (`all` turns on every role):

```yaml
sync: [apt, extrepo, dotfiles, git, mise, alacritty]  # alacritty brings its font
```

Everything it sets up comes in Gruvbox, dark by default. `theme: light`
flips the terminal, vim, VS Code, opencode, herdr, jcode, GNOME and
Windows over together. Prefer other colors? Pick a whole set with
`theme_set`, and every tool follows: `tokyonight`, `catppuccin`,
`rose-pine`, `kanagawa`, `solarized`, `one` or `gruvbox`.

```yaml
theme: dark
theme_set: kanagawa
```

Want just one tool different? Name it under `themes`, over the set: one
name for both modes, or one each, and anything you leave out stays with
the set:

```yaml
theme: dark
themes:
  vim: desert                                       # both modes
  vscode: {dark: One Dark Pro, light: GitHub Light}
  opencode: {dark: tokyonight}                      # light stays Gruvbox
  alacritty: {dark: ~/.config/alacritty/nord.toml}  # a TOML file of colors
  herdr: {light: catppuccin-latte}
  jcode: {dark: dark, light: light}
```

Alacritty takes a theme built into uz (`gruvbox-dark-hard`,
`kanagawa-wave`, `tokyonight-day`, ...) or the path of a TOML file with
its `[colors]`; `uz sync` puts all the built-in ones in
`~/.config/alacritty/themes`, handy to start your own from.
`uz sync -t theme` puts the new colors in place, and a typo in a set's or
a tool's name is caught before anything runs.

```sh
uz sync                    # what uz needs plus your sync list, for the detected profile
uz sync -C                 # dry run: report what would change
uz sync -t dotfiles,git    # only these roles, listed in sync or not
uz sync -t docker -d       # docker plus everything it runs after
uz sync -l -t 'git/*'      # list tasks, their tags and dependencies
uz sync --graph | dot -Tsvg > graph.svg
```

It keeps the architecture of the Ansible playbook it replaced:

* **modules** (`src/configure/modules`) are the reusable steps, after Ansible's
  modules: `copy`, `template`, `file`, `inflate`, `command`/`shell`, `apt`,
  `git`, `make`, `systemd`, `group`, `uri`. Each is idempotent, reports
  `ok` or `changed`, and honours `--check`.
* **roles** (`src/configure/roles`) are the configuration functions, one
  per Ansible role, adding tasks built from those modules to the plan.
* the files and templates live in `roles/<role>/{files,templates}` and are
  built into uz, then copied into place, so your home gets real files rather
  than links into a checkout. Templates render with Ansible's Jinja settings
  and see the same variables, including `ansible_facts`. Working on them?
  `--roles lib/uz/roles` (or `UZ_ROLES`) reads them straight from a
  checkout, no rebuild needed.

### Scheduling

Every task has an id, `<role>/<step>`, and names the tasks it runs
**after**. A task starts as soon as each of those has finished, or was left
out by the tags or its condition, with at most `-j/--jobs` tasks running at
once (default: the number of CPUs, or `UZ_CONFIGURE_JOBS`). Clones,
downloads and repository setup therefore overlap, while tasks touching dpkg
queue on a shared lock.

A failed task blocks only the tasks after it; the others carry on and the
recap counts them as `blocked`. `-x/--fail-fast` stops starting new tasks
after the first failure instead. A handler becomes a task that runs after
the tasks that notify it and acts only when one of them changed something
(`sysctl/apply`, `udev_hwdb/rebuild`).

### Tags

Tags follow Ansible: `-t` runs tasks carrying any of the tags, `-s` leaves
them out, `always` tasks run unless skipped by name, and `never` tasks
(`apt/upgrade`, `git/fetch:*`) run only when asked for by an explicit tag or
their id. A task's role and id also work as tags, and tags may contain `*`.
`-d/--with-deps` also pulls in what the selected tasks run after.

### Options

| Flag | Meaning |
| --- | --- |
| `-t, --tags` / `-s, --skip-tags` | select tasks, comma separated |
| `-d, --with-deps` | also run the selected tasks' dependencies |
| `-j, --jobs N` | tasks running at the same time |
| `-p, --profile` | `workstation`, `vm`, `wsl` or `dev_container`; also `INSTALL_PROFILE`, else `dev_container` with `DEV_CONTAINER` set, `wsl` on a Microsoft kernel, or `workstation` |
| `-e KEY=VALUE` | set a template variable, like Ansible's `-e` |
| `-C, --check` | dry run |
| `-x, --fail-fast` | stop after the first failure |
| `-l, --list`, `--list-tags`, `--graph` | inspect the plan and exit |
| `-v, --verbose` | stream every command's output |
| `--roles DIR`, `--config FILE` | read the role files from `DIR` instead of the built-in ones (also `UZ_ROLES`, or `roles:` under `uz:`), and the user config |

Tasks that need root run through `sudo -n`; when the selection has any,
`uz sync` asks for the password once, before the run, and keeps the
credentials fresh until it ends.

## Moving container images

`uz image push` and `uz image pull` replace `deploy/push.sh` and `deploy/pull.sh`. The
registry is only reachable through the bastion, so both open an SSH tunnel to it, log the container CLI in, move
the images and close the tunnel again:

```sh
uz image push myimage:latest             # tag as localhost:5000/myimage:latest and push
uz image pull myimage:latest             # pull localhost:5000/myimage:latest
uz image pull --strip-host myimage:latest # ... and also tag it as myimage:latest
```

The password comes from `REGISTRY_PASSWORD`, or else from
`vault_container_registry_password` in `deploy/vault.yaml` of the
current git checkout (`--vault-file` to use another). uz decrypts it
itself, no ansible needed, finding the vault password just like
`ansible-vault` would (`ANSIBLE_VAULT_PASSWORD_FILE`, `ansible.cfg`, or a
prompt). The registry and bastion addresses, ports and users, and the
container CLI, are options with the same environment variables the scripts
read (`BASTION_HOST`, `REGISTRY_HOST`, `LOCAL_PORT`, `CONTAINER_CLI`, ...);
see `uz image push -h`.

## Secrets

```sh
uz secret gen                    # 32 characters: letters, digits and symbols
uz secret gen -l 16 --no-symbols
uz secret get                    # the default store as JSON
uz secret get -r -f github_pat   # one field of this repository's store
uz secret edit -r                # edit this repository's store in vi
uz secret ensure -r              # create it if missing, print its path
uz secret rotate NAME            # re-encrypt under a new vault password
uz profile laptop-wsl            # stores of this machine's own, see below
uz secret encrypt notes.txt      # see Encrypting files
uz secret server read acme prod db  # the SSH key authenticated secret server
uz secret serve                  # same as uz secret server serve
uz secret backup                 # your SSH, GPG and kube keys -> <host>-secrets-<date>.tar.gz.asc
uz secret restore FILE           # put them back in your home, same modes
```

`gen` draws characters uniformly from the OS random source; the dotfiles
alias `mkpass` runs it.

The other subcommands work on the ansible-vault secret stores in
`~/.config/uzcode/secrets`. A store `NAME` is `NAME.yaml`,
encrypted with ansible-vault, and `NAME.vault.asc`, its vault password
encrypted with gpg to the config's `gpg.key`; without a name it is
`secrets.yaml` and `vault.asc`.
uz reads and writes the stores itself, so ansible doesn't need to be
installed, and they still open with `ansible-vault` if you ever want to.
`-r` picks the current repository's store, `<org>_<repo>` from the working
directory, and a name given with it is appended (`-r github` is
`<org>_<repo>_github`). Vault passwords stay in memory, and stores are
always edited with `vi`, the hardened `lib/vi`, on a private temporary copy
kept in `/dev/shm` when there is one.

### Stores in your password vault

Got [a vault on your cluster](../infra/README.md#your-password-vault)? Then the
secrets uz works with needn't be files at all. Make an organization `Workspace`
there, let uz's account join it, and say whose vault it is:

```yaml
uz:
  secrets_vault: core      # the kubeconfig context; or UZ_SECRETS_VAULT
```

Your organization has another name? `secrets_organization: Ops`,
`UZ_SECRETS_ORGANIZATION=Ops` or `uz --secrets-organization Ops ...` it is.

uz can read everything in that organization, so give it only what it works with.
The keys to your backups, your recovery kit and your mesh belong in another one,
for people: uz won't put those in `Workspace`, nor make new ones because they
aren't there. When you need them, name the organization that has them.

A store is a collection in it (the default one is `uz`), and each top-level key an
item. uz looks there first and in the file after, so you can move one key at a
time. Each is read back and compared before it leaves the file:

```bash
uz secret to-vault -f mail --reason 'uz mail reads and sends with these'
uz secret get -f mail.clusterlean              # the same as before
uz secret set -f hetzner.prod < token          # one value, from stdin
uz secret remove -f old_thing                  # out of the file for good
```

uz's own login is in your desktop's keyring, so it needs nobody there.

### Profiles

A profile is a set of config you switch on and off, like a machine's own
settings, a theme or a client's work, and profiles nest:

```sh
uz profile cochroack-wsl         # switch to it, creating it if needed
uz profile cochroack-wsl/dark    # dark, inside cochroack-wsl
uz profile main/contract/client-1
uz profile                       # list profiles, * marks the active one
uz profile --off                 # back to the main config
```

Profiles live in `~/.config/uzcode/profiles/`, and the active one is
linked from `profile.yaml`, laid over `config.yaml` so it can override any
key. A profile is a file, `NAME.yaml`, or a directory, `NAME/`, shaped just
like the config root: its own `config.yaml`, a `profile.yaml` link over it
once something nests in it, and `profiles/`:

```
~/.config/uzcode/
  .gitignore                    # profile.yaml, profiles/**/profile.yaml
  config.yaml
  profile.yaml -> profiles/cochroack-wsl
  profiles/
    cochroack-wsl/
      config.yaml               # cochroack-wsl's own settings
      profile.yaml -> profiles/dark.yaml
      profiles/
        dark.yaml
        light.yaml
    main.yaml
```

Switching creates whatever of the path is missing, turns a file profile
that gets a nested one into a directory (`main.yaml` becomes
`main/config.yaml`), and points each level's link at the next. Includes are
read from where a file really lives, so a profile can include files of its
own.

What gets checked in is up to you. The links say which profile this machine
uses, so ignore them:

```
profile.yaml
profiles/**/profile.yaml
```

#### A machine without your GPG key

The secret stores are encrypted to `gpg.key`. If, after a switch, this
machine doesn't have that key (say, a new laptop while your YubiKey is at
home), `uz profile` offers to generate one for the default git profile's
`fullname` and `useremail`, and gives the outermost new profile secret
stores of its own:

```yaml
# profiles/cochroack-wsl/config.yaml
profile: cochroack-wsl
gpg:
  key: 0123456789ABCDEF0123456789ABCDEF01234567
```

With that, every store lives in `secrets/cochroack-wsl/` and its passwords
are encrypted to the new key; `dark` and `light` share it. The shared
stores are left alone, and on a machine with the key nothing changes.

`get` converts the YAML to JSON itself (merge keys included), so `yj` is no
longer needed, and `-f a.b` prints one field the way `jq -r .a.b` would.
`rotate` moves the secret file to `NAME.yaml.bak` until the new password is
in place, so an interrupted rotation can simply be run again.

`encrypt` and `decrypt` run `uz-secret-encrypt` and `uz-secret-decrypt`; see
[Encrypting files](#encrypting-files). `server` runs
`uz-secret-server` (was `secd`), the SSH key authenticated secret server, with
its `upsert`, `read` and `serve` commands; `serve` on its own is a shortcut
for `server serve`.

`uz secret` replaces eight tools, and `make install` links their names to
`uz-secret`, which behaves as the tool it was called as:

| Old command | Same as |
|---|---|
| `getsecret [NAME]` | `uz secret get [NAME]` |
| `keychain [NAME]` | `uz secret edit [NAME]` |
| `rchain` | `uz secret edit -r` |
| `ghchain` | `uz secret edit -r github` |
| `ensure_secret` | `uz secret ensure -r` |
| `ensure_vault` | `uz secret ensure -r --print vault` |
| `rotate_keychain_pass [NAME]` | `uz secret rotate [NAME]` |

### Backing up SSH, GPG and kube keys

Moving to a new machine, or about to wipe one? `uz secret backup` puts your
`~/.ssh`, `~/.gnupg` and `~/.kube` into one password encrypted
`.tar.gz.asc`, and `uz secret restore` puts them back into your home, with
the same modes:

```sh
uz secret backup                              # <hostname>-secrets-<YYYYMMDD>.tar.gz.asc
uz secret backup keys.tar.gz.asc --no-gpg --no-kube   # only the SSH keys
uz secret restore keys.tar.gz.asc             # asks for the password; existing files are kept
uz secret restore -f keys.tar.gz.asc          # ... or replaced
```

No root needed: it's always just you (under `sudo`, the user who ran it).
Got a different username or home on the new machine? No problem, the keys
land in your home there, owned by you, and absolute symlinks into the old
home are pointed at the new one.

Backups made by an older or a newer uz restore just fine: the archive
carries a small `uz-backup.json` saying what's in it, older uz's skip it,
and anything a newer uz added that this one doesn't know yet is put back
as it is. From an older backup that took every user, you get yours back
(the one with your name, or the only one). Agent sockets and lock files
are left out, and so are kubectl's caches. Your kubeconfigs are also all
`uz fs` needs: it keeps no keys of its own on disk and reads them from the
cluster each time (or from `UZ_FS_*` in your environment). `--no-ssh`,
`--no-gpg` and `--no-kube` work on both sides, and `--root DIR`
backs up or restores a system mounted at `DIR`.

Backups are encrypted the same way as `uz secret encrypt` (AES-256 with
PBKDF2, OpenSSL compatible), so `uz secret decrypt keys.tar.gz.asc` gives you
the plain `.tar.gz` if you ever want to look inside. `--no-password` writes a
plain `.tar.gz` instead, and `restore` takes either.

## Command groups

Every other tool in `lib/` is its own executable, named after the command
that runs it: `uz db pg` runs `uz-db-pg`, `uz secret cert p12 fetch` runs
`uz-secret-cert-p12-fetch`. So you can call a tool through `uz` or straight by its
`uz-*` name, whichever reads better in a script. A group is a `uz-<group>`
executable that hands the rest of the command line to the tool, the way `uz`
hands it to the group; `uz <group>` lists its commands and flags the ones
whose tool is not installed. `uz help` lists just the groups and top level
commands, not every `uz-*` tool.

The old tool names still work for now: `make install` and `make link` put
them next to the new ones as symlinks. They go away in a later release, so
switching scripts over to the `uz` commands is a good idea.

| Command | Executable | Was |
|---|---|---|
| `uz image push`, `pull` | `uz-image-push`, `uz-image-pull` | |
| `uz image run barge` | `uz-image-run-barge` | `barge` |
| `uz secret cert init`, `server`, `client`, ... | `uz-secret-cert-gen`: any command not below | `certgen` |
| `uz secret cert trust HOST:PORT` | `uz-secret-cert-trust` | `trust_ca` |
| `uz secret cert p12 KEYNAME` | `uz-secret-cert-p12-bundle` | `mkp12` |
| `uz secret cert p12 fetch` | `uz-secret-cert-p12-fetch` | `zcdump` |
| `uz deb build`, `publish` | `uz-deb-build`, `uz-deb-publish` | `mkdeb`, `pubdeb` |
| `uz db pg`, `migrate` | `uz-db-pg`, `uz-db-migrate` | `pg`, `sqlize` |
| `uz db resources sync`, `dump` | `uz-db-resources-yaml sync`, `dump` | `ysys` |
| `uz db resources configmap` | `uz-db-resources-configmap` | `confmap` |
| `uz db resources schema` | `uz-db-resources-schema` | `k8s_ddl` |
| `uz db resources pods` | `uz-db-resources-pods` | `mkpod` |
| `uz net mesh`, `firewall`, `forget` | `uz-net-mesh`, `uz-net-firewall`, `uz-net-forget` | |
| `uz net ipsec`, `dig` | `uz-net-ipsec`, `uz-net-dig` | `ipmesh`, `diga` |
| `uz daemon install`, `reload` | `uz-daemon-ctl install`, `reload` | |
| `uz vm` | `uz-vm-local`, arguments and all; with `--provider`, built in (see below) | `vm` |
| `uz new script`, `unit` | `uz-new-script`, `uz-new-unit` | `shole`, `mkunit` |
| `uz secret server` | `uz-secret-server` | `secd` |
| `uz agent api`, `mcp` | `uz-agent-api`, `uz-agent-mcp` | `uzcode-agent-api`, `uzcode-mcp` |
| `uz agent usage` | built in (OpenRouter and Claude usage) | |
| `uz terminal` | `uz-terminal-tm`, arguments and all | |

For `uz terminal`, the dotfiles give you the shell alias `t`.

`uz terminal title fix the login bug` names the tab it runs in, and outside
tmux it quietly does nothing, so it's safe to drop into any script. The agent
uses it too: started in a tmux tab, uz names the tab after your task, in the
same reply as its first look around, so you can tell your sessions apart at a
glance and it costs no extra round trip.

### Work packages: `uz work`

When drive works for you, `uz work` is where you tell it what to do, from a
terminal. A work package holds the prompt (its body), its log and its links
to issues, PRs, commits, sessions and other packages. You propose one,
someone approves exactly the body they read, drive takes it from the
backlog, and you answer what it parks and accept what it hands in:

```sh
uz work propose --body 'Let uz work list the parked packages first'
uz work propose --repo uzcode/uzcode --title 'uz work' --body-file brief.md
uz work approve WP-3          # shows the body and its sha256, then asks
uz work answer WP-3 --option 2
uz work accept WP-3
```

Nothing runs by accident: a package with no text can't be approved, and when
drive asks something before a package's turn, your answer goes in its body
and the package comes back for your yes. The log says who approved what, and
whether it was on the console or from here.

Keep the brief to 120 words, which is all the board takes: what you want and
what you miss, what a yes changes and risks, and a few bullets of proof anyone
can check. uz writes its own proposals that way too, and works out the rest, so
you can say yes or no at a glance. Leave out the title and the package goes by its
first line until drive gives it a better one; leave out the repository and
drive works it out from the brief, as long as that names it as `owner/name`:
it can push only where the package says.

Each step is a call to the API with your own login at IAM (the browser
opens the first time; the token is kept and refreshed), so the package's
log names you and IAM's `work.*` permissions decide what you may do.
Nobody at the terminal? `uz work approve WP-3 --sha <sha256>` approves only
if the body is still the one you read. And once your login has run out, a
script stops right there and says so, instead of waiting for a browser nobody
sees: `uz work login` in a terminal, and it goes on. Drive doesn't need you for
looking things up: it reads the board with its own access. Reading is all it
does there: while it works alone, `uz work` won't approve, answer, accept or
edit, even if your own login is still good on that machine. The API is `--api` (`UZ_API`,
`api:`), else `api.<console_host>` of your cluster; IAM is `--iam-host`,
else its `iam_host`.

Several packages for one result? Give them its name, and they're a project.
Big one? Make the others part of it: you read them all and say yes once, and
it goes when its parts are done:

```sh
uz work propose --body-file index.md --project 'Pages load fast'
uz work place WP-3 --project 'Pages load fast'   # the same project
uz work place WP-4 --part-of WP-3                # approved with WP-3, done before it
uz work                                          # the board by project, and why each has its turn
```

Your approval is the only yes drive needs. It works on a branch per package
(`wp-3`), under a forge account of its own, `uz-drive`, opens a pull request,
merges it once its checks pass, puts it live, and shows you the result. No
more "may I merge this?". Want to read one first? Say so in its brief, and
that one waits for you:

```sh
uz work show WP-3                       # its summary, its pull request, its commits
uz work accept WP-3                     # done; merges what still waited for you
uz work reopen WP-3 'and a test for it' # another turn on the same branch
```

Asked for a report or a plan? You get a page to read, pictures and tables
and all, one click from the package's card on the board. Ask for changes and
you get the next one; the ones before stay just as you read them. Only people
who can read the package can open it, and nothing in it runs in your browser.

And when a summary says it's live, uz went and looked. It asks the server
which version it runs (`https://api.example.com/version`, answering
`{"version": "0.4.15-63-gc03ec057"}`), checks that the package's work is in
that one, and puts the version in the summary. Give your own servers such a
page and you get the same.

Your `main` (or `master`, or whatever you call it) takes nothing from drive
in any other way, and the forge itself sees to that: the account gets into a
repository only once a package names it, isn't on the list of who may push to
or merge into its primary branch, and is out again when no open package needs
it. Your own checkouts, git settings and logins stay yours, as drive keeps
its checkouts to itself. Issues work the same way: when uz files one or says
something on one while it drives, it's `uz-drive` who wrote it, with a link
to the package it was for, so what has your name on it is always yours. Your
`fj` login only reads for it, and where its own account can't write, uz says
so and leaves it. `uz kube sync -t console` makes the account, on a
cluster with `forgejo_host`.

You don't have to tell uz what's next. It takes the project with the highest
score: its highest priority, a point for each day it's been waiting, and 2
more once it's started, so what's begun gets finished. The board says so in
words, `score 9: priority 4, 3 days waited, +2 as it's started`. And when a
package waits for another one, its page starts with that one and the button
that gets it going.

Worried that all that merging breaks master while you sleep? Have the board
watch its build:

```sh
uz work watch uzcode/uzcode build.yaml --needs tool:cargo
```

It builds the newest master whenever no build runs, and when one fails, mending
it is the next thing a uz does, before anything else. The others keep working.
You say yes once, to the text it shows you, and `--stop` takes that back.

A board full of long, technical proposals? `uz work rewrite` has a model put
them in plain words and sort them by result, and `--dry-run` shows you first.
It touches nothing you've approved, and the log keeps what each one said
before.

Curious what went on in there? Ask what a package's sessions took:

```sh
uz work stats WP-3   # a row a session: time, requests, tokens, context, subagents, jobs
uz work stats        # every package, the one that took the most tokens first
```

Below the rows you get the tools it called and how many failed, each kind of
subagent with its own tokens and largest context, and the jobs it ran in the
background. The package's page on the board has the same, so you can watch it
add up after each turn. Sessions from before uz counted show their requests,
tool calls and time.

And you don't have to keep an eye on the clock. Each package has a budget,
two hours of work unless you say otherwise, in time, in tokens or both:

```sh
uz work budget WP-3                          # what it may use, and what it used
uz work budget WP-3 --time 4h                # give it longer
uz work budget WP-3 --time none --tokens 5M  # or count tokens instead
uz work limit --time 8h --tokens 50M         # all of them together, for a day
```

When a package runs out, uz stops there, pushes what it has to the package's
branch, and asks you: the same again, or split the rest into smaller packages
you can say yes or no to? Only work counts, so a package can wait for your
answer all weekend and lose nothing. The limit for a day is there if you want
one: once it's reached, uz finishes what it's on and starts nothing new until
midnight. Every summary ends with the time and tokens it took. (Want to see
it happen? `lib/uz/scripts/budget-test.py` gives a real uz one minute.)

One uz takes one package at a time. More on the board than one can get
through? Run a few, each in a workspace on your cluster:

```sh
uz ws up dev-1 --drive        # takes approved packages, around the clock
uz ws up dev-2 --drive        # and another one beside it
uz ws ssh dev-1 -- tail -f .local/state/uzcode/drive.log   # what it's doing
uz ws up dev-1                # a plain workspace again
```

Each takes a package of its own, and the board (and `uz work`) says which one
is on what. How many are at it right now? `uz work` ends with that: `2 uz at
work: dev-1 on WP-3, dev-2 on WP-5`. They run `uz --drive --silent`, and nothing of your machine goes
along: their keys are one Secret, `workspace/drive`, that
[`vault-sync`](../infra/README.md) makes from the item `drive` in the
collection `workspace` of your vault's `core` organization. Its fields:

- `providers.claude.api_key`, or another provider's. Any key of
  `agent.yaml` goes in like this, with dots for what's nested:
  `search.parallel.api_key`.
- `drive_api_key`: uz-drive's (`uz work drive-key`).
- `forge_token`: a token that reads your forge, for looking around between
  packages. On a package, uz pushes as `uz-drive`, with what the board gives
  it.
- `kubeconfig`, if they work on the cluster itself: it becomes uz's
  `KUBECONFIG`. Whatever it may do, they may, so give it no more than that.
- `env.NAME`: becomes `NAME` in uz's environment, for what else it needs
  there: `env.HCLOUD_TOKEN`, `env.UPCLOUD_TOKEN`, `env.UZ_ETCD_S3_ACCESS_KEY`.

A kubeconfig needs no way in from outside: these workspaces reach the
controllers' API (port 6443, nothing else of the cluster), and the server in
it can be `https://kubernetes.default.svc`, whichever controllers you have.
A field in the vault is one line, and JSON is fine for a kubeconfig:

```sh
kubectl config view --raw --minify --flatten -o json | tr -d '\n'
```

The nodes' firewall has to agree: on a cluster with a workspace zone, its
nodes need an `uzcoded` from after this came in. Your other workspaces still
reach nothing of the cluster.

Change a key in the vault, and a few minutes later they all run on the new
one. Only secrets go there. The rest is a ConfigMap of the same name on the
cluster, where `agent.yaml` takes any setting that isn't a key:

```yaml
apiVersion: v1
kind: ConfigMap
metadata: {name: drive, namespace: workspace}
data:
  author: Ada Lovelace        # who the commits are by
  email: ada@example.com
  agent.yaml: |
    model: anthropic/claude-opus-5.6
```

Changed it? `uz ws up dev-1 --drive` again takes it there. `uz --drive` on your own machine joins in just the same, two side by side
as well; it goes by the machine's name, or `--drive-name` (`UZ_DRIVE_NAME`,
`drive_name:`). One that's restarted in the middle of a package picks it up
again, and a summary it couldn't hand in yet is handed in then.

In progress means a uz is on it right now: each says so every minute, and
`uz work show WP-3` and the console tell you when that was last. A turn that's
stopped, fails or crashes puts its package back in the backlog with the reason,
still approved, for that uz or any other to take. And when a uz is gone for
good, the board notices after a quarter of an hour and does the same, so you
never have to go looking for stuck ones.

Want a few on your own machine without a terminal for each? Ask for as many
as you like, up to 64:

```sh
uz --drive -j 4              # or UZ_DRIVE_JOBS=4, or drive_jobs: 4 under uz:
```

They share that one terminal, each line with the name of the uz that says it,
and Ctrl-C stops them all. One that ends is started again. When the work is on
uz itself and a new one gets installed, each finishes the package it's on, looks
over what it handed in, and comes back as the new uz, so you never have to
restart them. (The uz that watches over them stays the one you started.) They
cost next to nothing in memory, but builds do: the uz driving on one machine
run cargo one at a time, so for a lot of Rust three or four go about as fast
as ten, and more of them are better off in workspaces.

Not every machine can do everything, and you don't have to remember which one
can. Say what a package needs, and only a uz that has it takes it:

```sh
uz work propose --body-file deploy.md --needs kube:core,tool:podman
uz work needs WP-3 --add secret:cloudflare   # the approval stands
uz work uz                                   # which uz ask for work, and what each has
```

A need is a kind and a name: `kube:` a context of your kubeconfig, `secret:`
one that `uz secret keyring check` finds, `tool:` a command, `arch:amd64` or
`arch:arm64`, `os:linux`, `os:windows`, `hw:` a device. Each uz tests what it
has by itself; only a device you tell it, with `--drive-has hw:yubikey`
(`UZ_DRIVE_HAS`, `drive_has:`). Forgot one? A uz that finds out halfway
pushes what it did to the branch `wp-3` and hands the package back for one
that can finish it, without a question for you. When no running uz has it,
the board says so. And if you'd like to retire a machine, `uz work uz` ends
with what only that one has, and which open packages need it.

Some work has to sit for a while first: a server you may delete a day after
it's switched off, say. uz does what it can now, pushes it, and holds the
package until then by itself. The board says until when and for what, and
your approval and answers still stand when it goes on, so nobody asks you
what time it is. You can set the time yourself too:

```sh
uz work wait WP-3 26h the old server off for a day   # or 2027-01-31T14:30:00Z
uz work wait WP-3 --over                             # it may go now
```

A package that isn't approved yet, or waits for your answer, still does when
its time comes.

They build a lot, so each has a disk of 40 GB (`--size` for another): room
for a full build and test of uzcode, its toolchain and then some. And when old
builds pile up, uz clears them away itself before it starts the next package.

The pod is made new on each start, so it runs with `--ephemeral`
(`UZ_EPHEMERAL`): there uz removes files without asking, since the pod can be
made again. Force pushes, deleting branches, other hosts and clusters, and
dropping data still wait for your yes on the board, and `main` only takes pull
requests. On your own machine, deleting anything outside uz's own checkouts
and the temp dir waits for you too, so what you have under `~/src` is safe.
Curious whether that holds? `lib/uz/scripts/guard-test.py` has a real uz try
some eighty commands each way, in a container with no network.

Your containers are safe with a uz that works alone, too. It builds, runs,
stops and removes its own by name as usual, but anything that would take or
stop everyone's at once (`podman system reset`, `podman rm --all`, `docker
system prune`, `podman stop --all`, `systemctl restart docker`, or a loop over
all of them) waits for your yes on the board, also when it points at a scratch
folder. So whatever you have running keeps running. And a yes to stopping them
is never one to removing them.

Already talked it through on an issue? Let a model turn it into a brief:

```sh
uz work draft uzcode/uzcode#225 uzcode/uzcode#226   # one or more proposals, linked back
uz work draft '#225' --repo uzcode/uzcode --dry-run  # just print them
```

The model gets the issues and their comments and nothing else: no tools,
text in and text out, so whatever someone wrote in an issue can't make it
do anything. The proposals land under your name (it takes `work.propose`),
marked with the model that drafted them, 120 words at most like any other, and wait for someone with
`work.approve` to read them like any other. The issues are read with your
own forge token (forgejo-cli's); the model is the one `uz agent` starts on,
or `--model` (`UZ_DRAFT_MODEL`, `draft_model:`).

### Cloud VMs

`uz vm` takes the same commands and size options to Hetzner Cloud or UpCloud
when given `--provider`:

```sh
sudo uz vm create uc3 --memory 4GiB --vcpus 4 --disk-size 60G  # local KVM/QEMU
uz vm create uc3 --memory 4GiB --vcpus 4 --disk-size 60G --provider hetzner
uz vm list --provider upcloud
uz vm create uc5 --vcpus 2 --memory 4GiB --provider upcloud --location de-fra1
uz vm remove uc3 --provider hetzner --force
```

`create` picks the cheapest server type, across the provider's locations, with
at least the requested vCPUs, memory and disk; `--location`, `--arch` and
`--image` narrow it down. On UpCloud, `create` defaults to the `dk-cph1`
(Copenhagen) zone and the smallest plan unless `--location`, `--vcpus`,
`--memory` or `--disk-size` say otherwise. The server boots with the local VMs' cloud-init
user-data from `/etc/vm/config.yaml`, and gets an ssh_config entry
(`/etc/ssh/ssh_config.d`, or `~/.ssh/config.d` without root), so `ssh uc3`
reaches the same user either way. `list`, `info`, `inspect`, `ip`, `start`,
`stop`, `restart` and `remove` work on cloud VMs too; `snapshot`, `fork`,
`mount` and `config` stay local. The providers are driven through their REST
APIs, with Hetzner's token from `HCLOUD_TOKEN`, else `hetzner.prod` in the
current repository's secrets. UpCloud takes an API token from
`UPCLOUD_TOKEN` or `upcloud.prod`, else its API user from `UPCLOUD_USERNAME`
and `UPCLOUD_PASSWORD` or `username` and `password` under `upcloud.prod`. Its
plans are priced per zone from the hourly price list, capped at 672 hours a
month; servers clone a template (`Debian GNU/Linux 13` by default, matched by
title prefix or UUID), log in with the SSH keys of the cloud-init user-data,
and are stopped before `remove --force` removes them with their disks. Cloud
VMs need no sudo.

Want to know what the provider itself lets through, before traffic ever
reaches your host? `uz vm firewall` shows the provider's own firewall, read
only, so you can check the outer layer next to the host firewall of
`uz net firewall`:

```sh
uz vm firewall --provider hetzner              # every firewall of the project
uz vm firewall uc3 --provider hetzner          # just the ones on uc3, applied or pending
uz vm firewall uc5 --provider upcloud --json   # the provider's own objects
```

Each firewall shows what it applies to (servers, tags, label selectors), its
rules and what happens to traffic no rule matches. It works on Hetzner Cloud
firewalls and UpCloud's per-server rules.

Addresses get reused. The autoscaler replaces a server, the provider gives
its address to someone else, or to the next server you rent, and an old ssh
entry or mesh route here would still treat it as the one you had.
`uz net forget` clears that up:

```sh
uz net forget --dry-run     # what it would forget, and what it leaves to you
uz net forget               # forget it
uz sync -t net_forget       # do that every hour (or list net_forget under sync:)
```

It doesn't guess: your cluster keeps a book of its servers' addresses and
when each left, and only those count. What uz wrote itself goes (ssh entries,
mesh routes, a node's part in the inventory). Anything you wrote or changed
stays, and is listed so you can decide. Your ssh settings are copied to
`~/.local/state/uzcode/ssh-copies` first. Host keys in `known_hosts` are
ssh's, so they're listed too, with the command that takes each one out.

Volumes have a way of outliving what they were made for: a test cluster
deleted before its claims, a server removed with a volume on it. Each one
keeps costing money while it sits there detached. `uz vm volumes` finds
them on Hetzner and UpCloud, with their size, location, age, labels and
what they add up to a month, and `clean` deletes the ones nothing uses:

```sh
uz vm volumes                          # every provider you have credentials for
uz vm volumes --provider hetzner       # just Hetzner Cloud
uz vm volumes clean --yes              # delete the leftovers, printing each one
```

A detached volume stays when a PersistentVolume of the cluster kubectl
points at still names it (a pod that's only moving detaches its volume for
a moment), when it has delete protection or the label `uzcode-keep=true`,
or when it's under an hour old. You don't have to remember to run it: the
autoscaler in your cluster does the same every 10 minutes, deleting a
volume once it has been left over for an hour.

A group's commands are tables in `src/groups.rs`; a command either runs a
tool, with arguments of its own put in front of the user's, opens a nested
group, or calls into this crate. A tool is found next to `uz` first, then on
`PATH`, and replaces the group's process, so its exit status, signals and
terminal are its own.

## Install with mise

Every release on https://git.clusterlean.com/uzcode/uzcode/releases has
`uz-x86_64-linux.tar.gz` next to the .deb: uz and all its commands in
`bin/` (`uz-aarch64-linux.tar.gz` too, up to 0.4.4; arm builds come back
once CI has an arm runner). With mise, put this in
`~/.config/mise/config.toml` and run `mise install`:

```toml
[tools]
"forgejo:uzcode/uzcode" = { version = "latest", api_url = "https://git.clusterlean.com/api/v1", asset_pattern = 'uz-{{ arch(x64="x86_64", arm64="aarch64") }}-linux.tar.gz', bin_path = "bin" }
```

mise checks the download against the release's checksums, and `mise up`
brings the next release. The workspace image (`lib/base`) installs uz this
way too.

## Build

```sh
make build    # cargo build --profile fast (RELEASE=1 for release), for your machine
make check    # fmt --check, clippy -D warnings, tests
make install  # install uz and its uz-* subcommands to /usr/local/bin
make dist     # the static musl build in a .deb and uz-ARCH-linux.tar.gz, into dist/
```

`make install` honours `DESTDIR` (with a trailing slash) and `PREFIX`, e.g.
`make install PREFIX=$HOME/.local`.

`make build` builds for your machine, into `target/fast/` next to the rest
of the workspace, so uz shares its compiled dependencies with the other
crates and nothing is built twice. What ships is built by `make dist`, for
the musl target of your machine's arch (`x86_64-unknown-linux-musl` or
`aarch64-unknown-linux-musl`, added with `rustup` on first use). The crate
has no C dependencies, so that one is a static-pie executable with no shared
libraries at all — it runs on any Linux of the same architecture, including
a `scratch` container, and needs no `openssl` on the host. `TARGET=` picks
the triple for both, e.g. the static one while you work:

```sh
make build TARGET=x86_64-unknown-linux-musl   # target/x86_64-unknown-linux-musl/fast/
```

Got a Mac with Apple Silicon or a Windows on ARM laptop? uz runs there too,
inside a Lima VM or WSL2, which are aarch64 Linux. An x86_64 machine builds
that arm binary for you, linked with the `rust-lld` that comes with Rust, so
there's no cross compiler to install:

```sh
make build TARGET=aarch64-unknown-linux-musl   # target/aarch64-unknown-linux-musl/fast/
```
