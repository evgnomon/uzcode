# uz work and uz --drive

## uz work

The board of work packages. A package has a body, which is all the uz that
takes it gets to read, so it has to say everything the work needs. It goes
from proposal to backlog once approved, a uz that drives takes it, may park
it with a question, and hands it in for review.

```bash
uz work                                  # the board, and how many uz are at work
uz work list --state backlog
uz work show WP-3                        # body, approval, open question, links and log
uz work propose --repo uzcode/uzcode --title 'uz work' --body-file brief.md
uz work propose --body 'Let uz work list the parked packages first'
uz work propose --body-file deploy.md --needs kube:core,tool:podman
uz work draft uzcode/uzcode#225 --dry-run  # a model writes proposals from issues
uz work edit -h                          # a new title or body; a new body clears the approval
uz work plan WP-3 10                     # priority, higher first
uz work needs WP-3 --add secret:cloudflare   # who can take it; the approval stands
uz work comment WP-3 mind the docs too   # drive reads it the next time it takes WP-3
uz work link WP-3 issue uzcode/uzcode#222    # issue, pr, commit, session, blocks or relates
uz work uz                               # which uz ask for work, and what each has
uz work session WP-3                     # what ran in its latest session
uz work stats [WP-3] [--json]            # time, tokens, context, subagents, jobs
```

These decide something, so they are the user's to call. Run them only when
they said so:

```bash
uz work approve WP-3 --sha 3f2a9c01b4d7  # exactly the body with that sha256
uz work answer WP-3 --option 2           # or the answer as text; without one, shows the question
uz work accept WP-3                      # the review is done
uz work reopen WP-3 the tests are missing
uz work drop WP-3
```

Without `--sha`, `approve` prints the body and its sha256, and approves
nothing from the agent, as there is no terminal to ask on. Show the user that
body, and pass its sha once they said yes.

A need is a kind and a name: `kube:` a kubeconfig context, `secret:` one that
`uz secret keyring check` finds, `tool:` a command, `arch:amd64`/`arch:arm64`,
`os:linux`/`os:windows`, `hw:` a device.

The commands log in at IAM in the browser when they have no token (`uz work
login`, `logout`): if one waits for that, the user has to do it.

`uz work drive-key` issues uz-drive's API key and keeps it in agent.yaml. It
revokes every key it had before, so other uz that drive stop until they get
the new one: `ask: true`. Don't use `--print` unless asked.

## uz --drive

A uz that works through the approved packages, a fresh context for each. It
picks the next one itself; there is no flag to tell it which.

```bash
uz ws up dev-1 --drive                   # one in a workspace, around the clock
uz ws ssh dev-1 -- tail -n 50 .local/state/uzcode/drive.log
uz ws up dev-1                           # a plain workspace again
uz --drive                               # on this machine, with suggestions: the user's terminal
uz --drive --silent                      # only loops over the board (keeps running)
uz --drive -j 4                          # four of them, silent (keeps running)
```

`--drive-name NAME` is what the board calls it, `--drive-has hw:yubikey` names
a device it can't find by itself, `--drive-repo` is where `uz work draft`
reads issues from, `--forge URL` is where it clones from. `--ephemeral`, set
in those workspaces, lets it push to main and remove files without a yes.

In a workspace its keys are the Secret `workspace/drive`, which `vault-sync`
makes from the item `drive` in the vault, and the rest (author, email, model)
is the ConfigMap `workspace/drive`. Run `uz ws up NAME --drive` again after
changing the ConfigMap. Never put a key in the ConfigMap.
