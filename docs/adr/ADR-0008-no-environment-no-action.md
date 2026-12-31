<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# ADR-0008: No environment, no action

- **Status:** Proposed. Accepting WP-97 accepts it.
- **Date:** 2026-12-31
- **Deciders:** Hamed Ghasemzadeh
- **Issue:** #298
- **Work package:** WP-97
- **Related:**
  [ADR-0001](ADR-0001-network-zoning-and-cluster-topology.md) (Amendment 6, the
  cluster owner),
  [ADR-0003](ADR-0003-identity-and-access.md) (permissions and roles),
  [ADR-0005](ADR-0005-work-packages.md) (the work board),
  [ADR-0007](ADR-0007-uzcode-clusterlean-and-names.md) (platform and company)
- **Replaces:** parts of [ADR-0004](ADR-0004-one-company-per-iam.md), listed
  [below](#what-this-replaces)

## Words used here

- **Deployment:** a running copy of the uzcode code. It has a login (its IAM).
  It has no servers to give you, and no price.
- **uzcode.ai:** the deployment Clusterlean runs. Its login is
  iam.clusterlean.com.
- **Environment:** what you work on. It has the provider keys, hosts, servers,
  clusters, workspaces, work board, and the services it uses (forge, vault,
  registry).
- **Grant:** who, which role, in which environment.
- **Account:** a person's login at the deployment's IAM. Agents have one too.
- **Operator:** whoever runs a deployment. For uzcode.ai that's Clusterlean.
- **Cluster owner:** the organization a cluster belongs to (ADR-0001,
  Amendment 6). Not a role.

## Context

uzcode.ai is a tool that's ready to use, and it's there to save people time:
setting up an environment, then running it and working in it every day. It gives
nobody a server. Those come from your own cloud provider (Hetzner and UpCloud
today, more later), with your own API token.

You can use it in two ways:

- on uzcode.ai, with an account at iam.clusterlean.com;
- on a deployment of your own, from the same code, with your own identity
  provider. That costs you time and tokens.

ADR-0004 saw uzcode.ai differently: accounts were for getting a cluster
started, and everything on it was Clusterlean's. The code grew up with that, so
nothing in it knows *which* set of resources a call is about:

- `provider_credentials`, `hosts`, `servers` and `host_enrollments` hang on
  `user_id`. The key of `provider_credentials` is `(user_id, provider)`, so
  nobody can have two Hetzner projects.
- Roles are global (`user_roles` in `lib/iam`), and a permission is always over
  your own things. Nothing can be shared.
- There's one work board per deployment, and `work.read` shows all of it.
- The forge is set per deployment (`UZCODE_AGENT_FORGEJO_URL`), and `FORGE` in
  `lib/console/src/lib/work.ts` is `https://git.clusterlean.com`, whoever runs
  the console.
- `Store::apply_retention` deletes a provider key that has no work left and
  hasn't been used for 30 days. The privacy notice says the same. That fits a
  one-time setup, not daily use.

So two people can't run one cluster together, one person can't keep production
and test apart, and a mistake about where you are is found out afterwards.

## Decision drivers

1. You always know where you are. Nothing runs on a guess.
2. Nobody reaches an environment without a grant from someone who has it. That
   includes Clusterlean's people in yours, and yours in Clusterlean's.
3. A cluster never needs the deployment, or a paid membership, to keep running
   (ADR-0003 and ADR-0004).
4. The same code for everyone. Clusterlean's names and resources are settings,
   not something the code knows.
5. What a request may do stays one query, on one database instance (ADR-0003).
6. One small team: use what's there, and move no more data than we have to.

## Decision

### 1. Deployment, environment, grant

A **deployment** has accounts and environments. An **environment** has
everything else. A **grant** joins the two.

- An environment has any number of clusters. A cluster is in one environment.
- An organization can have several environments, like production and test. An
  environment says whose it is, as text. There's no organization in the code,
  and nothing opens because two environments have the same one.
- Its name is unique in the deployment, as usernames are.
- One key per provider in an environment. Two Hetzner projects are two
  environments.
- Whoever creates an environment is its first `owner`.
- An environment always has at least one `owner`: the last one can't leave or
  be removed, only hand over or delete the environment.
- **Clusterlean's environment is one like any other.** No code knows its name.
  The role `staff` at IAM doesn't open it, or anyone else's, and neither does
  `owner` there.

### 2. Every call names its environment

The environment is in the path, right at the start:

```
GET  /environments/{environment}/hosts
POST /environments/{environment}/work/{key}/approve
```

It's in the path and not in a header, because a link and a WebSocket can carry
it too, it shows in the logs, and a route that needs one can't be written
without it.

| What's wrong | Answer |
|---|---|
| No environment named | 400, saying so |
| One that doesn't exist, or that you have no grant in | 404, the same for both |
| A key of another environment | 403, saying the key isn't for this one |
| Your role there doesn't allow it | 403, naming the permission |
| Your membership ended | 403, saying that |

It is **never guessed**. Not from the API key, not from the last one you used,
and not because you only have one.

What works without an environment, and nothing else does:

- logging in and out;
- your account: `GET /account`, your membership, your admin passkeys;
- listing the environments you have a grant in, creating one, and accepting an
  invitation to one.

Pages that say nothing about anyone (`/health`, `/hosts/install`, the public
keys for checking tokens) aren't calls in this sense. IAM's own management
(`iam.manage`) is about accounts, so it has no environment either.
`catalog.sync` does: it reads the provider with an environment's key, so it
needs a grant there as well as the staff permission.

How each client names it:

- **Console:** in the address (`/e/{name}/hosts`), and always on the page. After
  logging in you get the list and pick one, even if it's a list of one.
- **uz:** `--environment`, `UZ_ENVIRONMENT`, or `environment:` in the config.
  Without one it stops, and lists yours. A setting you wrote is naming it; uz
  never writes it for you.
- **uz, straight to a cluster** (`uz kube`, `uz ws`): these use a kubeconfig, not
  the API. A cluster carries its environment's id in `kube-system`, written when
  it's founded or taken in. uz compares it with the one you named, and stops if
  they differ.
- **MCP tools:** each tool takes `environment`, or the server is started with
  `UZCODE_MCP_ENVIRONMENT`.
- **Drive:** `uz --drive` is started with an environment like any uz, and works
  on that board only.

**Hosts.** A host calls with its own secret, and no person is behind the call.
Its environment is the one it was enrolled in: the enrolment token was made in
an environment, the host's row was made from that token, and the secret leads to
that row. That's not a guess, since the secret works for one host in one
environment. A host can't name another. When a cluster's controller enrols a new
node, the node lands in the controller's environment. To move a host, enrol it
again.

**Tickets** (a shell, a relayed act) are signed with the environment in them.

**An API key belongs to one environment**, chosen when it's made. The call
still names the environment, and both have to match. A key can do what was
chosen for it, and never more than its maker may do there now.

### 3. What a call may do

A call goes through when all of these hold:

1. the account may use the deployment. On uzcode.ai that takes a trial, a paid
   membership or a waiver;
2. the account has a grant in the named environment, whose role has the
   permission;
3. for an API key: the key has the permission too.

The roles in an environment:

| Role | Can |
|---|---|
| `owner` | Everything there. Only an owner makes or removes an `owner` or `admin`, sets or removes a provider key, or deletes the environment |
| `admin` | Run it: hosts, servers, node groups, everyone's workspaces, admin shells, the services it uses. Invite a `developer` or a `viewer` |
| `developer` | See it, make workspaces and use their own, make API keys for themselves |
| `viewer` | See it |
| `work-owner`, `work-reviewer`, `work-agent` | The board's roles as in ADR-0005, now per environment |

The roles come with the code, as today. A person can have more than one. A grant
says who gave it and when, and can have an end date.

ADR-0004's rules for granting hold inside each environment: nobody gives more
than they hold, only an `owner` makes an `owner`, and every change is in the
audit log. Making an owner takes a passkey touch. An API key never grants
anything.

You get in by invitation: an owner or admin invites an email address or a
username, and you accept it with your account. Until then you're not in, and
nobody can put you in an environment you didn't ask for.

**Workspaces** hold their maker's own secrets, so in a shared environment they
stay personal. A developer sees all of them, and opens, stops and closes their
own. An admin can stop and close anyone's. No role gets a shell in someone
else's workspace through the console. That's a rule for the console, not a wall:
who is admin on the cluster can get into any pod.

**Drive** is per environment. Its identity gets `work-agent` in each environment
when that's created, since no person may hold or give that role (ADR-0005). It
does nothing until someone with `work.approve` there makes its key. Drive has no
membership of its own: the key stops working when the person who made it loses
the grant or their membership.

### 4. Where environments and grants live

| Option | Good | Bad | Outcome |
|---|---|---|---|
| A. In IAM | One place for "who may do what"; tokens can carry it | A deployment with another identity provider would have no grants. IAM would have to know every deployment's environments. Tokens grow with each one, and a removed grant works until they run out | Rejected |
| B. In the API | Next to what the grant opens: one query, foreign keys, and gone when the environment is. Works with any login. A removed grant stops at once | Two places to look: IAM for the account, the API for the environment | **Recommended** |
| C. A relationship engine (OpenFGA, SpiceDB) | Can share single resources | Another service to run, for a need nobody has (ADR-0003, option C) | Rejected |

**IAM answers who you are**, whether your membership runs, and what you may do
on the deployment itself (`iam.manage`, `catalog.sync`). **The API answers what
you may do in an environment.** `lib/iam` keeps no tenants and no scope.

The rules aren't written twice: the API already links `lib/iam`, and uses its
permissions and its no-climbing check (`iam::may_change`) for grants in an
environment. The API writes the same audit lines as IAM does. "Why can she do
that?" gets its answer from the environment's own page and `uz env show`.

`login.forgejo` stays at IAM: IAM hands Forgejo the login, and Forgejo has
permissions of its own. It opens the forge, not the environment.

In the database:

- `environments` is hashed on its own id, as `users` is.
- `environment_grants` and everything in an environment live with it.
- `user_environments` is the index that lists yours, as `user_api_keys` does for
  keys. It only helps to list. It never opens anything.
- The work board stays one table on the main database, with an environment on
  each package.

### 5. A cluster's admin access

Today the admins of a cluster are written in the user config (`oidc.admins` and
`passkeys` in `groups.yaml`) and delivered by hand. The controllers' signer
makes an admin token only for a touch of one of those passkeys. That has a
property worth keeping (#152): whoever can write in the API's database can't
make themselves admin of a cluster.

| Option | Good | Bad | Outcome |
|---|---|---|---|
| A. The API sends the list, the cluster follows | A grant works at once | Whoever holds the API's database is admin of every cluster on it | Rejected |
| B. By hand, as now | The API can't make an admin | A removed person stays admin until somebody remembers. It needs the config of one machine, which is going away (#274) | Rejected |
| C. The grant lets you ask, the cluster keeps its own list, and an admin confirms who's added | Removing works at once; adding takes a passkey the cluster already trusts | A new admin waits for an existing one | **Recommended** |

How C works:

- **To get an admin shell** you need both: `shell.admin` in the environment
  (`owner` and `admin` have it), and a passkey on the cluster's own list.
- **Adding:** a grant with `shell.admin` puts a request on each cluster of the
  environment. An admin of that cluster confirms it with a passkey touch. The
  signer makes the challenge for exactly that change (which account, which
  passkey), checks the touch against its own list, and then adds the person.
- **Removing:** when the grant goes, the API stops giving tickets at once and
  tells each cluster's signer, which drops the person and ends their sessions. It
  needs no touch, because removing gives nobody access. A cluster that's
  offline hears it when it's back. A token already made works for at most 15
  minutes more.
- **The last admin** of a cluster is never dropped that way. So a broken or
  hostile API can't lock an owner out.
- **The first admin** is whoever founds the cluster: their passkeys go along
  when it's founded. The cluster trusts the deployment that once, as it does
  with the install script.
- **Clusters that exist** keep the list they have. It moves from `groups.yaml`
  to the cluster itself, and the public `GET /admin-passkeys` closes.

An admin of the cluster can always get in without uzcode.ai: over SSH, through
their own bastion, with the kubeconfig on a controller.

### 6. How today's rows move

| Option | Good | Bad | Outcome |
|---|---|---|---|
| A. Everyone starts empty, and enrols again | No migration | Every host and key again by hand | Rejected |
| B. A first environment for each user, with a new id | Clean ids | Rows move between database instances, and every host's secret (it carries its owner's shard) has to be replaced | Rejected |
| C. A first environment for each user, whose id is the user's id | Every row stays where it is. Host secrets and enrolment tokens keep working. A task halfway through needs no change | A first environment's id equals an account's id, which means nothing after that | **Recommended** |

With C, `environments` starts with the same shard map as `users`, and
`environment_id` starts as `user_id`. Environments made later get a new id.

| Today | Goes to |
|---|---|
| Provider keys | The user's first environment |
| Hosts, and enrolment tokens still open | The same. The hosts don't notice |
| Servers, and tasks under way | The same |
| Clusters, node groups and workspaces | With the host that reports them: they're no rows of their own |
| Who made a workspace | Set for the environment's only person. New ones record it |
| API keys | The user's first environment, with the permissions they had |
| Drive's key | The environment the board goes to |
| Work packages, their logs, links and sessions | Clusterlean's environment, with their numbers (`WP-97` stays `WP-97`) |
| The work roles held at IAM | Grants in that same environment; then the roles go from IAM |
| `UZCODE_AGENT_FORGEJO_URL` and its token | That environment's forge |
| Admin passkeys | Stay with the account: a passkey is a person's |
| Account, membership, invoices | Stay at IAM |

A user with nothing of their own gets no environment. They create one when they
need it; until the old paths are gone, the first thing they make comes with one.
The name of a first environment is the username, and an owner can
change it.

**Which environment is Clusterlean's?** The first environment of the account
that `core`'s hosts are enrolled under. So the board lands next to the cluster
it's about. The migration takes that account from a setting of the deployment,
and stops if there are packages and no setting. Another deployment sets its own.

Later boards start at `WP-1`. A package's number is unique in its environment,
and since every call names that, `WP-1` is never two things.

**No guessing on the way there.** While every account can have only one
environment, the old paths keep working, since there's only one answer. Creating
a second one and inviting people opens only after the old paths are gone. An
old `uz` then gets an answer that says to update.

### 7. How long a provider key is kept

| Option | Good | Bad | Outcome |
|---|---|---|---|
| A. 30 days without use, as now | The least kept | Made for a one-time setup. In daily use a quiet month is normal, and then closing a server fails because its key is gone | Rejected |
| B. A longer time without use, like a year | Forgotten keys go in the end | The same surprise, only later | Rejected |
| C. Until an owner of the environment removes it | Does what people expect | A forgotten key stays | **Recommended** |

What goes with C, so that a forgotten key isn't a silent one:

- The environment's page says when each key was last used.
- After 90 days without use, and when the last owner's membership ends, we mail
  the owners a reminder that the key is still there. The mail deletes nothing.
- Removing a key works without a membership.
- A key goes with its environment, and the environment goes with its last
  owner's account (below).

The privacy notice changes in the same package as this code. Until then the 30
days hold, in both.

### 8. The membership

The only price is the membership fee for an account at iam.clusterlean.com, paid
there. Creating an environment has no price, and neither has being invited to
one. Everyone who uses uzcode.ai has a membership of their own, invited or not.
The people running an environment don't pay for each other, and one person's
lapsed membership doesn't stop the others.

When a membership ends, that person can log in, see their account, leave an
environment, remove a provider key, delete an environment they own, and pay.
Their environments and grants stay, and work again when the membership does.

**A cluster keeps running**, whether uzcode.ai disappears or the membership
ends. Hosts keep calling with their own secret, and lose nothing if nobody
answers. What you lose is the console, the board, and shells from the browser.

When someone deletes their account, their grants go. An environment with
another owner goes on. One where they were the last owner is deleted too, after
a warning that names who else is in it. The servers stay at the provider: they're
yours.

### 9. What a deployment works with is a setting

An environment names its forge, vault and registry, with the credentials for
them if they need any. The console gets the forge's address from the API. The
code has no clusterlean.com name as a default, for these or for mail, the
website or IAM: what isn't set isn't used, or stops with a message that says
what's missing.

What stays is where uzcode itself comes from, like the link to its source and
the releases that hosts install. That's the platform's address, not an
integration.

Your own IAM comes with your own deployment. That's `lib/iam`, or another
provider once the API can ask one: today it asks IAM what an account holds
(`/oauth/subjects/{id}`), which only `lib/iam` answers. With the grants in the
API, all it still needs is who you are and whether you may use the deployment.

On uzcode.ai the account at
iam.clusterlean.com is the default, and a cluster founded there gets no IAM of
its own.

## What using uzcode.ai means

Said openly, because you should know before you put a key in:

- **Other users can't touch your resources.** Only the people you grant access
  can, with the role you gave them.
- **Clusterlean can, technically.** uzcode.ai stores your provider keys
  encrypted, and it holds the secret that decrypts them, because it has to use
  the keys for you. So Clusterlean, as the operator, can decrypt them. Whoever
  has a provider key can do what the key can: make, reset and delete servers,
  and by that reach what's on them. The same goes for the credentials of your
  forge or registry if you give us those.
- **Shells go through uzcode.ai.** Your cluster opens a workspace's shell when
  uzcode.ai asks for one, so the operator could ask too.
- **An admin token takes a passkey your cluster trusts.** Someone who only got
  into our database can't make one. It's no protection from an operator who
  changes the page you touch your passkey on.
- **What holds us back is rules and traces, not mathematics.** No role at
  Clusterlean opens your environment. The one way in without a grant is on the
  database, for an environment that lost its owner. It's in the audit log, it
  raises an alert (ADR-0004), and it shows in your environment's own log.
- **If that's not good enough, run your own deployment.** It's the same code,
  and then the operator is you.

The page where you add a key says the short version of this, with a link to the
privacy notice.

## What this replaces

In ADR-0004:

| It said | Now |
|---|---|
| An account on uzcode.ai is for bootstrapping | For bootstrapping, running and working, every day |
| Everything on uzcode.ai is Clusterlean's | Each environment is its owner's. Clusterlean has one of them |
| A cluster bootstrapped there gets its own IAM from day one | Its own IAM comes with its own deployment |
| No scope on a grant | A grant is in an environment. IAM's own roles still have none |
| Provider keys go when the bootstrap is done | They stay until an owner removes them (section 7) |

What stays from ADR-0004: any deployment can have its own IAM, found by
`IAM_URL`; the owner tier; nobody grants more than they hold; every way in
leaves a trace; your own domain; and a cluster that needs nobody at Clusterlean.

ADR-0003 left sharing for later. This is it. ADR-0005's board becomes one per
environment, with its rules unchanged. ADR-0007 stands: uzcode.ai has no price,
and using it is a second way next to running it yourself.

## Order of work

Environments first, then grants and sharing. Each part fits one session, and
leaves everything working for the people who are there.

Environments:

1. The `environments` and `environment_grants` tables, each user's rows in a
   first environment, and the API reading by environment (WP-98).
2. Every route of the API takes its environment in the path, and keys and tickets
   belong to one (WP-99).
3. uz, drive and the MCP tools name it (WP-100).
4. The console names it (WP-101).
5. The work board moves into Clusterlean's environment (WP-102).
6. The forge, vault and registry are an environment's settings, and
   clusterlean.com names leave the code (WP-103).
7. The old paths go, and you can create and delete environments (WP-104).
8. Provider keys stay until removed, with the privacy notice (WP-105).

Grants and sharing:

9. Roles in an environment decide what a call may do (WP-106).
10. Invitations, in the API and `uz env` (WP-107).
11. People and workspaces of one's own, in the console (WP-108).
12. A cluster's admins follow the grants (WP-109).
13. A cluster knows its environment, and founding one on uzcode.ai needs no IAM
    of its own (WP-110).

Until part 9, IAM's permissions still say what someone may do, as today, and a
grant only says where. Nobody is invited before part 10, so the only grants are
each first owner's, and those of the people who use the board now. Nothing opens
before its check is there.

## Consequences

### Good

- Production and test are apart, and a command for one can't land in the other.
- A team can run a cluster together, and someone who leaves is out at once.
- Clusterlean uses uzcode.ai the way everyone does. What annoys us gets fixed
  for all.
- People know what the operator can see before they hand over a key.
- Most data doesn't move, and no host has to be enrolled again.

### Bad

- One more thing to say in every command and every call. A setting helps for
  uz; scripts have to be changed once.
- Every client breaks once, when the old paths go.
- Clusterlean now keeps other people's keys for as long as they use uzcode.ai.
  It's more to protect, and more to answer for under GDPR.
- Two places decide access: IAM for the account, the API for the environment.
- A new cluster admin waits for an existing one to touch a passkey.

### Risks and mitigations

| Risk | Mitigation |
|---|---|
| A query forgets the environment, and shows another's rows | The store takes an environment, not a user, so it doesn't compile without. A test walks every route with a caller from another environment and expects 404 |
| A route ships without one | The router refuses it, like one without a permission (ADR-0003) |
| The migration puts rows in the wrong place | The ids are the same, so it changes no owner. Rows are counted before and after, and it's tried on a copy first |
| The API's secret leaks, and with it every provider key | It's the thing to protect most. It isn't in the database, so a copy of the database alone opens no key |
| Someone is granted more than was meant | An invitation names the role in plain words, only owners make owners, and grants can end by themselves |
| An owner loses their account | Another owner. Else the audited way in on the database |

## Revisit when

- An environment needs two keys for one provider: give the keys names.
- An organization has so many environments that granting one by one is a chore:
  look at groups of people.
- Someone wants to share one workspace or one host, not the environment: look at
  ADR-0003's option C again.
- Someone runs a deployment with an identity provider that isn't `lib/iam`.
- People want keys that the operator can't decrypt, for example used only by
  their own cluster.
