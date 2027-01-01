# uz work and uz --drive

## uz work

The board of work packages. A package has a body, which is all the uz that
takes it gets to read, and what a person says yes to: 120 plain words at most
(the API refuses more), as Today (what's wrong), After (what's true once it's
done), Limits (what must not happen) and Proof (how it shows), without file or
function names. The packages for one result form a project, and a package can
be part of another, approved with it and done before it. A package goes
from proposal to backlog once approved, a uz that drives takes it, may park
it with a question, and hands it in for review.

```bash
uz work                                  # the board, and how many uz are at work
uz work list --state backlog
uz work show WP-3                        # body, approval, open question, links and log
uz work propose --repo uzcode/uzcode --title 'uz work' --body-file brief.md
uz work propose --body 'Let uz work list the parked packages first'
uz work propose --body-file brief.md --project 'Pages load fast'   # or P-3, one there is
uz work place WP-3 --project 'Pages load fast'   # the approval stands
uz work place WP-4 --part-of WP-3        # a part of it; '' takes it out
uz work rewrite --dry-run                # long proposals in plain words, packages by result
uz work propose --body-file deploy.md --needs kube:core,tool:podman
uz work draft uzcode/uzcode#225 --dry-run  # a model writes proposals from issues
uz work edit -h                          # a new title or body; a new body clears the approval
uz work plan WP-3 10                     # priority, higher first
uz work needs WP-3 --add secret:cloudflare   # who can take it; the approval stands
uz work wait WP-3 26h the old server off for a day   # uz takes it up by itself after; --over ends the wait
uz work budget WP-3                      # what it may use before it's parked, and what it used
uz work limit                            # what today used, and the limit for a day
uz work comment WP-3 mind the docs too   # drive reads it the next time it takes WP-3
uz work link WP-3 issue uzcode/uzcode#222    # issue, pr, commit, session, blocks or relates
uz work uz                               # which uz ask for work, and what each has
uz work session WP-3                     # what ran in its latest session
uz work stats [WP-3] [--json]            # time, tokens, context, subagents, jobs
```

These decide something, so they are the user's to call. Run them only when
they said so:

```bash
uz work approve WP-3 --sha 3f2a9c01b4d7  # exactly the body with that sha256; one --sha more for each part
uz work answer WP-3 --option 2           # or the answer as text; without one, shows the question
uz work accept WP-3                      # done; merges its pull requests still open
uz work reopen WP-3 the tests are missing
uz work drop WP-3
uz work budget WP-3 --time 4h --tokens 5M    # `none` takes one away; 2h when nobody says
uz work limit --time 8h                  # past it no new package until midnight
```

A package past its budget is parked, its work on its branch, and
asks for the same budget again (option 1) or to split the rest (option 2).

Without `--sha`, `approve` prints the body and its sha256, and approves
nothing from the agent, as there is no terminal to ask on. Show the user that
body, and its parts' when it has any, and pass their shas once they said yes.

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
picks the next one itself: from the project with the highest score (its
highest priority, a point for each day it waited, 2 more once it's started).
There is no flag to tell it which; `uz work` says why each has its turn.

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
in those workspaces, lets it remove files without a yes.

It pushes only the package's branch, named after its key and title
(`wp-3-pages-load-fast`; `uz work show WP-3` has it), as the forge account
`uz-drive`, from checkouts of its own, and only to repositories the package
names. The approval
is the yes to merge: drive has the board open a pull request (`uz work show
WP-3`) and merge it once its checks pass, then deploys and installs. A package
whose body says a person looks first is merged by accepting it. When that merge
conflicts, `uz work accept` says so: reopen the package with a word on it.

In a workspace its keys are the Secret `workspace/drive`, which `vault-sync`
makes from the item `drive` in the vault, and the rest (author, email, model)
is the ConfigMap `workspace/drive`. Run `uz ws up NAME --drive` again after
changing the ConfigMap. Never put a key in the ConfigMap.
