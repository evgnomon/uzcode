<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# ADR-0005: uz work packages, drive's control plane

- **Status:** Accepted
- **Date:** 2026-12-25
- **Deciders:** Platform team
- **Milestones:** https://git.clusterlean.com/uzcode/uzcode/milestone/30 ("Work packages: drive's control plane"),
  then "No prompt reaches drive without a named approver"
- **Issue:** #218
- **Related:** #219, #220, #221, #222, #223, #224, #225 (this milestone);
  #226, #227, #228, #229, #230, #231 (drive on packages);
  [ADR-0003](ADR-0003-identity-and-access.md) (permissions, roles, groups),
  [ADR-0004](ADR-0004-one-company-per-iam.md) (one company per IAM, no climbing)
- **Followed by:** [ADR-0008](ADR-0008-no-environment-no-action.md): a board per
  environment, with the `work.*` permissions held there. The rules here don't
  change.

## Context

`uz --drive` follows a Forgejo milestone issue by issue, unattended. It's
how a lot of uzcode gets built now, and it works: one person sets the
goal, drive takes the issues one at a time, decides what can be undone,
parks what can't, and keeps going.

What it reads is the problem:

- `issue_prompt` in `lib/uz/src/chat/drive.rs` builds the prompt from
  the issue's body and its last five comments, whoever wrote them. The
  comment's author is printed, never checked.
- `answered` unparks an issue when anyone replies after drive's question.
  The first reply wins, from any account.
- Anyone who can sign up on git.clusterlean.com can comment. So anyone
  can write a prompt that drive runs alone, with the keys and the shell
  of the machine it runs on.
- Forgejo also fills with what only drive and its owner need: decide and
  park comments, the runway's questions, digests. People who come to talk
  have to read past them.

Forgejo is good at what it's for: people talking to people. What drive is
asked to do, and what it answers, needs its own place: only people
authorized in IAM write there, and every step names the person behind it.

## Decision drivers

1. Nothing drive runs unattended comes from someone who isn't authorized
   to ask for it (ADR-0003's driver 1, for prompts).
2. Every change drive makes traces back to a named person: who asked,
   in which words, who approved, who accepted.
3. Drive keeps its throughput. People act at the edges of a piece of
   work, not on every step inside it.
4. Forgejo stays the place where people talk, readable by the people
   there.
5. One small team: build on the API, IAM and console we already run, not a
   new service.

## Considered options

| Option | Summary | Outcome |
|---|---|---|
| A. Filter Forgejo | Drive reads only issues and comments by an allow-list of logins | Rejected: a login on Forgejo isn't an IAM grant, an edited comment keeps its author, and nothing pins what was approved |
| B. Approve every step | A person confirms each command or each turn | Rejected: drive stops being unattended; the throughput is the point |
| C. Lock Forgejo down | No sign-ups, or private repos only | Rejected: Forgejo is where people outside the team talk to us, and the prompt still wouldn't be pinned |
| D. Work packages in the API | A package holds the prompt, its log and its links; IAM decides who writes; an approval pins the body | **Chosen** |

## Decision

### Two places, two jobs

- **Forgejo is communication between people.** Issues, comments, PRs and
  reviews stay there. It gets status and links back from packages, never
  instructions.
- **A work package is the working record between the LLM and the
  authorized people.** It holds the prompt (its body), the updates as it
  moves between in progress and review, the pending decisions with their
  options, logs and summaries. Details others don't need (decide notes,
  runway questions, digests) stay on the package, out of Forgejo.

### What drive takes in

The only input drive takes is an **approved package plus the signed
amendments to it**: the answers to its parked decisions, each written by a
named person holding `work.answer`, and the comments such a person writes
on it (`POST /work/{key}/comments`), read the next time drive takes the
package. A comment on a package in `review` reopens it, when its writer
also holds `work.accept`; anywhere else it moves nothing. Nothing else
becomes part of the prompt.

- When drive needs something that isn't in the package, it parks the
  package with the question and its options, and goes on with the next
  one.
- It never reads Forgejo for instructions. A linked issue is named in the
  prompt, not quoted.
- A package whose body doesn't match the sha256 it was approved with is
  refused and parked.

As built (#228): drive's own turns around the packages run on the board
too, and nothing in any of its prompts comes from Forgejo. A **runway**
turn goes first when two or more approved packages are new to drive: it
parks the coming ones that will need a person, straight from `backlog`,
so the answers are in by the time drive gets there. When a package comes
back for a third turn, a **triage** turn proposes smaller packages to
replace it. Once nothing approved is left, a **review** turn checks what
the run handed in and proposes what's missing. Drive proposes under its
own name (`POST /work/proposals`, `work.run`), with no priority, and only
a person approves. Those turns see a package's body only when it reads as
approved, and of the other proposals only their keys, since nobody
approved their words. The run's **digest** goes in the log of every
package it names, not on Forgejo. The "what next" turn, with the user at
the terminal, suggests from the board what waits on them, and does it
with `uz work`, as them. The order of the work is the board's (see
"Projects, and which one goes first"): there are no milestones to pick from.

A package needs only its body. `repo` is optional: without one, the turn
works out from the body where the work is done, writes that in the
package's log, and clones what's missing from the forge (`forgejo_host`)
next to the other checkouts. So is the title: without one it's the body's
first line (`auto_title`) until a person or drive gives a better one
(`POST /work/{key}/title`, `work.run`, only while the package is in
progress, logged as an edit). Neither is pinned by the approval; the body
is.

### Accountability per package

People act at the edges only: they approve a package into the backlog,
answer its parked decisions, and accept its result. One approval covers
the work inside the package, merging, deploying and installing it included, so drive runs at its own pace between those
edges. Accountability is per package, not per line: every commit drive
makes names its package and the person who approved it (#229), and the
package's log says who did what.

As built (#229): while a turn is on a package, drive points git's
`core.hooksPath` at hooks of its own through the commands' environment
(`GIT_CONFIG_COUNT`/`KEY`/`VALUE`, so no repo's config changes).
`prepare-commit-msg`, which `--no-verify` doesn't skip, adds the
trailers `Work-Package: WP-42`, `Approved-by: <login>`, `Approved-sha:
<sha256>`, `Agent: uz <model>` and a `Refs: owner/name#N` for each linked
issue; `post-commit` notes the commit; each then runs the repo's own
hook, and every other hook name is only the repo's own. It's code, not
something the model has to remember. After each turn, stopped or not,
drive attaches the session (`POST /work/{key}/sessions`, `work.run`): the
export as `uz agent export` writes it, each tool output cut to 2000
characters, kept in `work_package_sessions`; a `session` link; a
`commit` link for each commit it noted that carries the package's
trailer and is on a remote; and an `update` listing the commands it ran,
the files it wrote and the commits. `uz work show` then has who proposed
and approved it, the body in their words, its log and links, and `uz
work session WP-42` reads what ran (`GET /work/{key}/sessions/{id}`,
`work.read`).

*Added 2026-12-31.* What a session took is on its package too: uz counts
its requests and their tokens, its largest context, the tools it called and
how many failed, its jobs, each subagent with the same counts of its own,
and the time that went to the model and to tools
(`lib/uz/src/chat/stats.rs`). The counts are saved with the session, so one
taken up again counts on, and go to the board in its export as `stats`; the
API keeps them beside it (`work_package_sessions.stats`), so a package's
page reads no conversation for them. They're numbers and names of tools and
models only, nothing of what was said. `uz work stats WP-42` and the
package's page show them, `uz work stats` compares the packages
(`GET /work/stats`, `work.read`), and the update after each turn has them in
a line. Of a session from before this, only its requests, its tool calls and
its time are known. There's no price: a subscription has none.

### Drive's own account, and pull requests

*Added 2026-12-31, for WP-4.*

Drive pushed as whoever was signed in on its machine, and its work reached
the primary branch by a push someone had said yes to, or sat on a branch
nobody was shown. Now a package arrives as a pull request:

- **Drive has a forge account of its own**, `uz-drive`, made by the
  console's kube role. It's a restricted account: it sees and writes nothing
  it wasn't let into, and has no room for a repository or a fork of its own.
- **It gets into the repositories a package names, and no others**: the
  package's `repo`, one its approved body says, or one a person says in an
  answer or a comment on it. The uz on the package asks (`POST
  /work/{key}/forge`, `work.run`), the API checks and lets the account in,
  and takes it out again once no open package is there with that repository
  (`work_package_repos`). A package that names none can be worked on once a
  person says which.
- **The primary branch takes nothing from it**, whatever it's called (`main`,
  `master`, anything else: the forge says which). Before the account is let
  in, the branch gets a protection rule whose push and merge lists hold
  everyone who may write there, and not drive; a rule that's there already
  keeps all else it says. The API then asks the forge, as drive, whether it
  could push or merge, and doesn't let it in if so. In front of that, uz's
  guard refuses such a push with no question on the board, as no yes lets
  it through, in a workspace too; and its `pre-push` hook lets only the
  package's branch go to the forge, only as `uz-drive`.
- **Each package has a new branch, named after what it is**:
  `wp-42-pages-load-fast`, its key and its title, in each repository it
  touches. The API names it as a uz first takes the package
  (`work_packages.branch`), and it keeps that name whatever it's titled
  later. *Until 2027-01-01 it was the key alone, so a list of branches said
  nothing; what was begun by then keeps its `wp-42`.* The work is done in
  checkouts that are drive's own (`~/.local/state/uzcode/drive-N/src`),
  the first uz on a machine included: the user's checkouts, git config and
  logins stay as they are. The commits are still by whoever git says there,
  with the trailers: a sign-off is a person's.
- **The approval is the yes to merging** (`POST /work/{key}/merge`,
  `work.run`, only by the uz on the package). The API opens the pull request
  by `uz-drive` in each repository where the branch has something new, or
  finds the one that's open, links it to the package with the commit it was
  at, and merges it as `uz-work` in the repository's own merge style. It
  holds back while a check runs or, in a repository with workflows, none is
  listed yet (for ten minutes after a push: then none is for that branch),
  when one fails that doesn't fail on the primary branch too, on a conflict,
  and when someone closed the pull request: that's a no. The merge commit
  names the package and the `Approved-sha`, and the package's log lists what
  was merged. So a package whose proof is something live gets there in one
  turn. *Before this, a
  person had to merge or say yes each time, on top of the approval, which
  asked them the same thing twice.* A package that says a person looks first
  isn't merged by drive.
- **Handing in** (`POST /work/{key}/review`) opens the pull request for what
  isn't merged yet, and **accepting merges it** (`POST /work/{key}/accept`)
  before the package is `done`. One that conflicts, was closed,
  or has moved since it was handed in is a 409 that says so, and the package
  stays in `review`. Dropping a package closes its pull request.
- **What drive writes on issues is `uz-drive`'s too** (`POST
  /work/{key}/issues` and `/issues/comment`, `work.run`, only by the uz on the
  package), since 2027-01-01. The API writes it, in the repositories the
  package names, and adds the link to the package, so neither is left to the
  model. On the uz's side `fj`, which is signed in as the machine's user, only
  reads while uz works alone. What the API doesn't offer, drive can't do on
  the forge: it says so, rather than use a person's login. *Before this an
  issue uz filed had the name of whoever's machine it ran on.*
- **Three tokens**, in the Secret `console/forgejo-drive`. `uz-drive`'s goes to
  the uz on a package while it's on it, which keeps it in a file only its
  user reads, outside every repository, until the turn is over; a commit with
  it in is refused, and it's taken out of the session that goes on the
  board. Its other one (`issue`) is for issues only and stays in the API, like
  `uz-work`'s for repositories (`merge`), which lets drive in and merges.
- A board without the account gets no packages worked on: uz says so and
  waits, rather than push as someone else.
- **Seen live** on 2026-12-31, with WP-4 in uzcode/uzcode itself: `uz-drive`
  pushed to `wp-4` and opened #309, and `uz-work` merged it into `master` on
  the approval, with nobody asked. It also went in seconds before the forge
  had listed its checks, over a minute after the push, so none had run: since
  then a merge waits for them to turn up.

What a part of a package made is on its own branch until it's accepted, so
the whole's turn merges those branches into its own. In `lib/api` it's
`src/work_forge.rs`, tested against a real Forgejo (`make test-forge`), with
uz itself driving a package on it.

### More than one uz at a time

Any number of `uz --drive` may take work from one board: on several
machines, side by side on one, or each in a workspace of its own (`uz ws up
NAME --drive`, a pod on the `workspace` node group). They are all
`uz-drive`, with the one API key, since what an identity may do is the same
for each. What tells them apart is a name each sends in `X-Uz-Worker`: the
machine's (a workspace's is the workspace's), or `--drive-name`.

- `next` gives each a package of its own and writes the name on it
  (`worker`). The board shows it on the card and the package's page while the
  package is in progress or in review, and the log says which uz wrote each
  line.
- `uz work` ends the board with how many uz are at work, by name and by the
  packages each is on (those in progress), or says none is.
- While a package is in progress, only the uz on it parks it, titles it or
  hands it in; any other gets a 409. So a uz whose turn ran on after its
  package was parked and answered, or a runway turn that read the package in
  the backlog, can't move it from under the one at work.
- The name is for telling uz apart, not for trust: whoever holds the key can
  send any name.
- Uz side by side on one machine each hold a lock (a seat); all but the
  first go by `NAME-2` and so on. Each works in checkouts of its own.
- A uz that was cut off (killed, restarted, its pod moved) gives back the
  package it was on when it's there again, and takes it up before any other,
  told that the turn before was cut off. One that never comes back goes
  silent, and the board gives its package to any other (see "In progress
  means a uz is on it now").
- `uz --drive -j N` starts N on one machine and keeps them running
  (`lib/uz/src/chat/drive/many.rs`): processes of their own, so one that
  fails takes no other with it. When a new uz is installed, each takes
  nothing more, reviews what its run handed in, and is started again as the
  new one. Only the first of them takes runway turns.
- The uz that drive on one machine run cargo one at a time, through a
  `cargo` before the real one on their PATH that holds a lock.

### In progress means a uz is on it now

*Added 2026-12-31, for WP-13.*

A turn that was stopped, failed or crashed left its package in progress.
Nothing said why, only the uz that had it could take it up again, and a
summary that couldn't be handed in was lost with the uz that held it.

- **A turn that ends early gives its package back**
  (`POST /work/{key}/return`, `work.run`, only the uz on it): `in_progress`
  to `backlog`, still approved, with the reason and where the work so far is.
  The next turn on it reads both. The uz that had it takes it up first
  (`first` in `POST /work/next`), since what isn't pushed is in its
  checkout, but any other may.
- **It counts as a turn**, unlike handing back for a need: the event is an
  `update` where that one is a `transition`. So a package whose turns keep
  failing gets a triage turn at its third, also when the turn takes uz down
  with it.
- **A uz says every minute that it's on its package**
  (`POST /work/{key}/alive`), from when it takes it until it's handed in,
  parked or given back. `alive_at` keeps the last time. After five minutes
  without, the board calls it silent; after fifteen, the API puts the package
  back in the backlog, and the log says when its uz was last heard of
  (`lib/api/src/work/alive.rs`).
- **Never one a uz still reports on.** After it starts, or after its database
  was away, the API waits those fifteen minutes before it takes anything
  back, since nobody could report meanwhile. A uz that was only out of reach
  says it's there again, and has its package back, if nobody did anything
  with it since. Taking a package is the first sign of life, so one whose uz
  never says a word after that goes back just the same.
- **A finished summary is kept on disk** until the board has it, so it's
  handed in after a restart too. When the package moved on meanwhile, it goes
  in the log. When the board refuses its words, the package is handed in
  saying so.
- **After a turn that failed, a uz rests** before the next: a minute, then 5,
  15 and 60 for each more in a row. Else a model that doesn't answer would
  fail every package in the backlog, one after the other.

### What a package needs, and what a uz has

*Added 2026-12-30, after WP-48.*

Not every uz can do every package. One on a workstation reaches `core` and
its secrets, one in a workspace pod may have no `kubectl`, and some work
will need Arm, Windows or a device plugged into the machine. `next` handed
packages out without looking at that. On WP-48 a pod without `kubectl` took
a deploy, read the failure as "the site isn't on the cluster" and parked it
with a question that had no right answer. On WP-47 and WP-51 the runway of
a pod parked packages for everyone because its own keyring lacked a token.

So a package says what it needs, a uz says what it has, and `next` gives a
uz only packages whose needs it meets.

- **A capability is `kind:name`**: `kube:core`, `secret:cloudflare`,
  `tool:podman`, `arch:arm64`, `os:windows`, `hw:yubikey`. It's never the
  name of a machine: which machine does the work may change, what the work
  takes doesn't.
- **uz tests what it has**: the OS and architecture it runs on, the tools
  on its PATH, a real call to the cluster, the secrets it can read with
  nobody there. The last two are tested again every five minutes, and
  whenever a turn says the package needs something. Only
  `hw:` is declared, with `--drive-has` (`UZ_DRIVE_HAS`, `drive_has:`),
  since there's no general way to test for it.
- **`next` matches**: the caller sends what it has, and gets the first
  package (by its project's score, then by priority) whose needs are all in
  it. At the same priority the
  one with more needs goes first, so a uz that can do much isn't on what
  any other could do. A uz that sends nothing gets only packages that need
  nothing.
- **A capability a uz lacks is no question for a person.** It adds the need
  and hands the package back (`in_progress` to `backlog`) for one that has
  it. It can add only what it tested and lacks, so a package can't go round
  between uz that say they have it: what fails in spite of the capability
  is parked, with the error. Handing back isn't a turn that failed, so it
  doesn't count towards triage.
- **Nothing stays behind**: before it hands a package back, uz pushes what
  it did to a branch (`wp-48`), and the log names it. A commit that's only
  in one pod's checkout is lost to the next uz, so code refuses to hand
  back while there is one, whichever turn made it. Changes nobody committed
  are refused once: they may be somebody else's.
- **The runway** leaves out packages the uz can't do. When it finds that
  one needs something the uz lacks, it adds the need instead of parking it.
- **Who sets needs**: whoever writes the proposal, drive and the drafts
  from issues included, and the approver sees them next to the body. They
  aren't part of the approved sha256: a need only narrows who may take the
  package, never what is done. Drive can add one, only a person takes one
  away.
- **The board says what waits for whom**: a package in the backlog whose
  needs no running uz meets says so, with the needs that are missing. A uz
  runs when it asked for work in the last ten minutes, or is on a package
  and asked in the last day. `uz work uz` lists them, and per machine what
  only that one has, with the open packages that need it: the order in
  which to add capabilities to pods. Once no open package needs any of it,
  uz needn't drive there any more.

As built: `needs` on `work_packages`, and `work_workers` for what each uz
said it has (`lib/api/src/work/needs.rs`); `POST /work/{key}/needs`
(`work.run`) hands back or adds a need, `POST /work/{key}/plan` sets them;
uz's tests are `lib/uz/src/chat/drive/has.rs`.

Needs send work to the right place; they give no access. Whoever holds
drive's key can claim any capability, so what a uz can really do is still
set by the credentials it was given. A pod gets `kube:core` by being given
a kubeconfig, on nodes meant for that, not by saying it has it.

Work that needs little and a step that needs much (write the text, deploy
it) are better as two packages, the first blocking the second.

### Until a set time

*Added 2026-12-31, for WP-96.*

Some work can only go on later. The old bastion could be deleted a day after
it was switched off, and drive took that package up too early twice, asking a
person about the clock each time.

- **A package can wait until a time** (`held_until`), and says for what
  (`held_for`). `next` leaves it alone until then, and after that it's like
  any other in the backlog: a uz takes it with nobody doing anything.
- **Drive holds the package it's on** with the time, once what can be done now
  is pushed (`POST /work/{key}/hold`, `work.run`): `in_progress` goes back to
  `backlog`, and that isn't a turn that failed. A coming one it may hold where
  it is. It can only make a package wait longer.
- **A person sets the time, or ends the wait**, with the other planning
  (`POST /work/{key}/plan`, `work.plan`; `uz work wait`; the package's page).
- **The approval and the answers stand**: a time changes when a package goes,
  not what is done. It replaces neither. A proposal or a parked package whose
  time comes still waits for its yes or its answer, and an answer doesn't end
  the wait.
- **The board says until when, and for what**, on the card and the package's
  page. Taking the package clears both; the log keeps them.

As built: `lib/api/src/work/hold.rs`. The clock is the API's.

### Projects, and which one goes first

*Added 2026-12-31, for WP-95.*

The board was one list, and drive took the highest priority in it, then the
oldest. Sixty proposals in a row told nobody which of them lead to the same
thing, and drive went from one piece of work to another without finishing
any result.

- **A project is the packages for one result** (`P-3`, "The website stays up
  when a server dies"). It's only that name: it has no body, nobody approves
  it, nothing of it reaches a prompt, and it's finished when its packages
  are. Naming the same result again is the same project. A proposal that
  names none goes in the project of the first package it links to.
- **A package can be part of another one** (`part_of`), in the same project.
  The whole goes once its parts are handed in: it doesn't wait for each to be
  accepted, so one approval carries the work to its end. A part that's still
  a proposal, in the backlog, in progress or parked holds it up.
- **Approving a package approves its parts that are still proposals**, and
  theirs. Whoever approves is shown each body and sends the sha256 of each;
  the API refuses the whole approval when a part is new or changed since. So
  every body that runs is still one a person was shown. A part added later
  waits for a yes of its own: else drive, which may propose, could have its
  own words approved.
- **Drive takes the project with the highest score**: the highest priority
  among its approved, open packages, plus a whole day's point for each day
  the first of those has waited since its approval, plus 2 once drive took
  any package in it. What's begun gets finished, and nothing waits forever
  behind a high priority. A package in no project counts as one of its own,
  with its parts. Inside the project it goes by priority, then by most
  needs, then by age. The score comes from one place
  (`lib/api/src/work/projects.rs`), for `next` and for the board, which says
  it in words; the package's log keeps why it was taken.
- **A proposal is 120 words at most**, which the API holds everyone to:
  what we want and what we miss, what a yes changes and risks, and a proof in
  a few bullets. Each fact comes with why the approver has to know it, and
  something is left to them only when nobody else can decide or do it.
  Whoever approves it should be able to judge it at a glance; how it's made
  is for the turn that does it (`PLAIN` in `lib/uz/src/work.rs`).
- **Drive may rewrite what nobody approved** (`POST /work/{key}/rewrite`,
  `work.run`): the title and body of a proposal, and where it belongs. Of an
  approved package it sets only the project. The words before stay in the
  log, and only a person drops a proposal. The rewriting is done by
  `uz work rewrite`, with a model that has no tools, as for drafts: nobody
  approved those words, so no turn with a shell reads them.
- **A blocked package's page starts with what it waits for**, each with its
  text and the buttons that settle it.

### A broken primary branch goes first

*Added 2027-01-01.*

Each merge waited for a build of 40 minutes, two at a time, so finished work
queued. Without that wait a merge can break the primary branch, and with a
merge every few minutes no build of it would ever end, as each cancelled the
one before.

- **The board builds the primary branch** of a repository it's asked to watch
  (`uz work watch uzcode/uzcode build.yaml`, `work_watches`): the newest
  commit, whenever none is being built. So however many merges there are, one
  slot does, and each build covers what came in meanwhile. A commit whose
  build didn't go well is built once more.
- **Nothing stops when one fails.** The board makes a package to mend it, which
  goes before every other (priority 1000), even the one a uz was on. The rest
  work and merge on. There's one such package at a time.
- **It's approved ahead.** At night nobody is there to say yes, so a person who
  holds `work.approve` says it once, to the text those packages have; the
  watch pins it, with who and when. The board fills in the address of the
  failed build and two commits, nothing anyone wrote on the forge. It covers
  getting that build green, by a fix or a revert, and no more; the log of each
  package says whose yes it was. `uz work watch --stop` takes it back, and
  dropping a package is a no until the build was green again.

The price: a break can be in the primary branch for two builds before it's
known. As built: `lib/api/src/work/watch.rs`.

### Documents to read

*Added 2027-01-01, for WP-145.*

A report or a plan that drive wrote had no page to read it on: it ended up
cut short in a summary, or as a file in a repository.

- **A package hands in a document** (`POST /work/{key}/documents`,
  `work.run`, only the uz on it): a text in Markdown with the images and files
  it names, 1 MB of text and 10 MB of files at most. On uz's side it's `drive
  document` with the file's path; uz finds what the text names itself, and
  refuses a name that isn't beside it. The board and the package's page link to
  it, and the console shows it as a page (`/work?wp=WP-42&doc=1`).
- **Each delivery is kept, and never changes.** They're numbered from 1, and the
  database refuses to change or remove one, as it does with the log. The same
  one sent twice is one delivery. Comparing two isn't built.
- **Who may read the package may read its document**, text, images and files,
  and nobody else: `work.read`, asked each time. There are no links that work
  without it.
- **Nothing in a document runs.** A model wrote it, maybe from what it read
  elsewhere, so it isn't trusted. The console makes the page's own elements from
  the Markdown: HTML in it, a comment too, shows as the text it is. Links go to
  the document's files, a place in it, or the web and mail; nothing else is
  followed. An image comes only from what was handed in, so opening a document
  tells no other site. The API sends every file to be kept, not opened, with a
  sandbox around it, so an SVG or an HTML file has no session to use.

They're in the API's database, next to the package (`work_package_documents`,
`work_package_document_files`). As built: `lib/api/src/work/documents.rs`,
`lib/uz/src/chat/drive/document.rs`, `lib/console/src/pages/work-document.tsx`.

### What a package may use

*Added 2026-12-31, for WP-11 (#118).*

Drive runs with nobody watching, and nothing said how long one package may
go on. So each has a budget, and past it a person decides.

- **A budget is working time, tokens or both**, whichever is gone first; two
  hours when nobody says. It's a person's to set (`work.plan`), at any time:
  the approval stands, since it changes for how long and not what. Drive
  can't, and what it proposes has the usual one.
- **Working time is what its turns take**, all of them together, from when
  one starts to when it ends, whatever it waits for meanwhile. Parked, in
  the backlog or in review a package uses none. **Tokens** are all the model
  reads and writes, the cache's and the subagents' too, as `uz work stats`
  counts them. Money is another matter (#199, #200).
- **The amounts are on the board**: uz says every minute what its turn has
  used, under the turn's own name, so a report that comes twice or late
  counts once. A uz that's killed loses a minute at most, and the next turn
  counts on from there. What's left comes back with each report, so a budget
  changed in the middle of a turn counts at once.
- **Past it, uz stops the turn in code**, wherever it is. What it did is
  kept: uz commits what's changed in its own checkouts and pushes it to the
  package's branch, merged with what that got elsewhere, never forced, and
  without new files that look like keys. In a person's checkout
  it touches nothing and says where the changes are. Then the package is
  parked with its numbers and two ways on.
- **The same budget again, or split the rest.** Any answer but the second
  begins the budget afresh. To split, drive gets one more turn that does no
  more of the work: it makes what's there stand on its own, proposes what's
  left as smaller packages, and hands the package in. Approving a package
  and sending back a review begin its budget afresh too: a person asked for
  more. An answer to any other question doesn't.
- **A day can have a limit**, for all packages together, from midnight in
  the time zone of whoever set it. Once it's reached, `next` gives out
  nothing until the next day; what runs goes on to its own end, and drive
  leaves its look ahead for later as well. There's none until someone sets
  one (`work.plan`). Drive's turns around the packages (runway, triage,
  review) are on no package, so they aren't counted.
- **A summary ends with what the package took**, and so does each line of a
  run's digest.

As built: the amounts are on `work_packages`, each turn's by day in
`work_usage`, the limit in `work_limits` (`lib/api/src/work/budgets.rs`);
`POST /work/{key}/usage` and `/over-budget` are drive's (`work.run`),
`/work/{key}/plan` and `/work/limits` a person's; uz's side is
`lib/uz/src/chat/drive/budget.rs`. `lib/uz/scripts/budget-test.py` shows it
with a real uz on a board made for it.

### Many to many

An issue can become several packages, and a package can cover several
issues. A package links to Forgejo issues, commits, PRs, sessions and
other packages (`blocks`, `relates`), each in any number. A link is a
pointer, never content: following it is for people, not for drive.

### States

```
proposal ──approve──▶ backlog ──next──▶ in_progress ──▶ review ──accept──▶ done
   ▲                    ▲ ▲                │               │
   │                    │ └────────────────│───reopen──────┘
   │                    │                  ▼
   │                    └──────answer──── parked
   ├─── editing an approved body (from backlog, parked)
   └─── answering what was asked ahead (parked from backlog)

backlog ──park (the runway asks ahead)──▶ parked
in_progress ──hand back (this uz lacks a need, or it waits for a time)──▶ backlog
in_progress ──return (the turn ended early, or its uz went silent)──▶ backlog
dropped: from any state before done
```

- **`proposal`**: a draft. Anyone with `work.propose` writes and edits it.
- **`backlog`**: approved. The approval pins the body by its sha256,
  with who approved it and when, and its parts with it. A package with no
  text, or a part with none, can't be approved. The console asks in a
  dialog with the whole text and its sha256, which a double-click doesn't
  get through, and the log says where each approval was made: on the
  console, with `uz work`, or with an API key, by the credential it came
  with.
- **`in_progress`**: drive took it (`next`: from the project with the
  highest score, its first backlog package with nothing blocking it and no
  time still to wait for), and is on it now. When its turn ends early it's
  in `backlog` again, with the reason.
- **`parked`**: drive needs an answer, on its turn or asked ahead from
  `backlog` by the runway (#228). The question and its options are
  on the package. An answer to what drive asked on its turn sends it back
  to `backlog`, the answer becoming part of its input. An answer to what was
  asked ahead goes in the body, after its question, and sends the package
  back to `proposal`: nobody began the work yet, the answer may change it,
  and what runs is what someone approved.
- **`review`**: drive finished, with a summary, its pull requests, its
  commits and its session linked.
- **`done`**: someone accepted it, which merged the pull requests still open. `review` can go back to `backlog`
  with notes (a comment on it is enough), which become part of its input
  like an answer; drive takes
  it up again by priority, the way it does after an answer (#227: a
  package back in `in_progress` was one `next` never handed out).
- **`dropped`**: from any state before `done`.
- **Editing the body of an approved package sends it back to
  `proposal`** and clears the approval. What runs is always what was
  approved.

Every transition is an event in an append-only log, with who made it (a
person, or drive's identity), from and to which state, and when. Events
are never updated or deleted.

### Who makes which call

Permissions in IAM (ADR-0003's `area.action`), first cut:

| Permission | Allows |
|---|---|
| `work.read` | see packages, their log and links |
| `work.propose` | create and edit proposals, link packages, and put them in a project or under another; drafts from issues land here under the proposer's name |
| `work.approve` | `proposal` → `backlog`, pinning the body, and the same for its parts; `dropped`; having a build watched, which approves ahead the packages that mend it |
| `work.plan` | priority and order in the backlog, the needs of an approved package, a package's budget, the time one waits for, and the limit for a day |
| `work.run` | drive's own identity: `backlog` → `in_progress` by priority, `parked` (from `in_progress`, or from `backlog` ahead of its turn), `review`, appending updates, giving the package in progress a better title, proposing under its own name (#228), putting waiting proposals in plain words and packages in projects, adding a need and handing back the package it's on for it, holding one until a set time, saying it's still on a package, having its work merged on its approval, giving it back when its turn ends early, saying what its turn used and parking what's past its budget |
| `work.answer` | answer a parked decision (`parked` → `backlog`, or `proposal` with the answer in the body when it was asked ahead), and comment on any package that isn't closed |
| `work.accept` | `review` → `done`, or back to `backlog` with notes, which a comment by someone who also holds `work.answer` does too |

The roles that carry them (#220) keep `work.run` apart from the people's
powers: drive's identity holds `work.read` and `work.run` only, so it can
never approve, answer or accept its own work (#230). People's roles never
hold `work.run`, so nobody passes for drive. Granting them follows
ADR-0004: nobody gives what they don't hold, and every grant names who
gave it. IAM also refuses any grant that would put `work.run` in the
same hands as one of the people's powers (`iam::run_apart`), on every
path, the break-glass one too.

The first grants come with IAM's migration `0007_work` (decided on
#220): whoever holds `owner` when it runs gets `work-owner`, and so does
a first owner made later; drive's identity `uz-drive`
(`uz-drive@agents.invalid`, no password, an address no mail reaches)
holds `work-agent` alone. Since no person holds `work.run`, nobody can
hand `work-agent` out through the management API: only a migration or
the break-glass `uz-iam iam`. What drive authenticates with is #230's.

### Drafts from issues

Turning Forgejo issues into packages is how a conversation becomes work
(#225). A model call with no tools (text in, text out, so injected text in
an issue can't act) writes proposals from the issues and their comments,
linked back to them. They land in `proposal` under the name of whoever
asked for the draft, and nothing runs until someone with `work.approve`
has read and approved them.

As built: `uz work draft <repo#n>...` runs on the caller's machine. It
reads the issues with the caller's own forge token, fences their text in
with a marker nobody could have known in advance, and makes one request
with no tools offered, on the model `uz agent` starts on (or
`--model`). What comes back is held to what was asked: a proposal links
only issues that were read and goes only to their repos. `POST /work`
takes the links and `drafted_with` (the model) with the proposal, in one
transaction, and refuses a drafted proposal that links no issue. The
mark stays through edits and approval, and `uz work show` and the
console say it next to the body, so the approver knows the words are a
model's, written from text anyone could have put there.

### Back to Forgejo, one way

When a package linked to issues changes state, the API updates each
issue's `work:<state>` label (#224). Nothing flows back: the board never
reads issue text or comments.

As built: a `reflect_work` task per write that may have moved a package
or linked an issue puts each issue's labels to what the packages are now,
one `work:*` label per package linking it, so a task stopped half way
does what's left when it runs again. An advisory lock per package makes
two tasks take turns. It's done as the Forgejo account `uz-work`, a site
admin (so private repos' issues are in reach) whose only token may touch
issues alone (`write:issue`); the console's kube role makes both on a
cluster with `forgejo_host` and keeps the token in console/forgejo-work.

It used to comment on each issue at every transition too. Forgejo mails a
comment to everyone watching the repository, so a package's way to `done`
was half a dozen mails nobody had to act on. It doesn't comment any more.

### The one mail

A parked package waits for a person, so that is what the board mails, and
all it mails: the question and its options, with where to answer, to the
person who approved the package. Its other moves are on the board for
whoever looks.

As built: the routes that park a package queue a `mail_parked` task, one
per park, which sends it through the console's mail account
(`console_smtp_*`) to the address IAM gave for the approver. While the
mail server can't be reached it's tried again, less and less often, until
it went out or the package was answered.

### Where the code lives

- **`lib/api`**: the tables (`work_packages`, `work_projects`,
  `work_package_events`, `work_package_links`, `work_package_sessions`) and the store with the state machine (#219), the
  routes under `/work` (#221), and the Forgejo labels and the mail for a
  parked package as resumable tasks (`lib/api/src/tasks.rs`).
- **`lib/iam`**: the `work.*` permissions and their roles (#220).
- **`lib/console`**: the board, columns per state, actions shown only to
  whoever holds the permission (#223).
- **`uz work`**: the command line for the same, through the API with the
  user's IAM login (#222): IAM's public client `uz-work` (PKCE, back to
  the loopback address, for whoever holds `work.read`), whose access
  tokens the API takes next to the console's (`IAM_CLI_CLIENTS`); never
  for a login to the console itself.
- **`lib/uz/src/chat/drive.rs`**: takes its work from `/work/next` and
  writes back to the package (milestone "No prompt reaches drive without
  a named approver", #226–#231); its runway, triage, review and "what
  next" turns read the board (#228). It no longer follows Forgejo
  milestones.

## Order of work

1. This ADR (#218).
2. Schema and store (#219), permissions and roles (#220).
3. The API routes with the state machine (#221).
4. Then, in any order: `uz work` (#222), the console board (#223), the
   Forgejo reflection (#224). After `uz work`: drafts from issues (#225).
5. Drive on packages, in the next milestone: its input (#226), park,
   decide and finish (#227), the milestone turns (#228), the trace (#229),
   its own identity (#230), irreversible commands refused in code (#231).

## Consequences

### Good

- Nobody without an IAM grant can put words in drive's prompt, and an
  approved prompt can't change under it.
- Every change drive makes answers "who asked, in which words, who
  approved, who accepted" from one place.
- Drive keeps running unattended: people show up to approve, answer and
  accept, not to watch.
- Forgejo gets quieter: a label with the state, not drive's working notes.
- Packages and issues don't have to line up one to one, so work can be
  cut the way it's best done.

### Bad

- One more step before work starts: someone approves each package.
  Drafts from issues keep it cheap, but it's a step.
- Two places to look: the conversation in Forgejo, the work on the board.
  Links both ways keep them close.
- Drive needs the API to work at all; without it, it waits.

### Risks and mitigations

| Risk | Mitigation |
|---|---|
| An approver approves text they didn't read | `uz work approve` and the console show the body and send its sha; the API refuses if the body changed since, or has no text |
| An answer changes the work after its approval | What drive asks before it begins is answered in the body, which is approved again |
| Injected text in an issue reaches the prompt through a draft | Drafts are written by a tool-less model call and land in `proposal`; a person approves the result |
| Drive's identity gets more than `work.run` | Its role holds `work.read` and `work.run` only; ADR-0004's no climbing; a test that the agent role can't approve, answer or accept (#220) |
| A parked package is unparked by a Forgejo reply out of habit | `answered` stops reading comments (#227); only `/answer` with `work.answer` unparks |
| Drive's work reaches the primary branch unapproved | Its account can't push or merge there, which the forge holds to; the API merges only the branch of a package a person approved, by pull request, once its checks pass, and the log and digest name each merge. One that should be read first says so in its body |
| The log is rewritten after the fact | Events are append-only; no route updates or deletes them |
| One approval covers too much | Keep packages small enough for one session, like issues today; drive parks what the package doesn't cover |
| A package needs what no uz has, and waits in silence | The board names the package and the needs that are missing |
| A uz claims a capability it doesn't have | Capabilities are tested, not declared, except `hw:`; they give no access, the credentials do |

## Open questions

- Whether `work.approve` and `work.answer` should need a recent passkey
  touch like the staff-only permissions (`iam::TOUCH_HOURS`), since they
  decide what drive runs alone.

## Revisit when

- Other people run drive on their own clusters and want packages shared
  across teams or IAMs.
- One approval per package turns out too coarse (or too fine) for the
  work drive does.
- Packages need a review step by more than one person.
