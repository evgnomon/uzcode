<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# ADR-0004: One company per IAM (uzcode.ai is mono-tenant)

- **Status:** Accepted
- **Date:** 2026-12-23
- **Deciders:** Platform team
- **Milestone:** https://git.clusterlean.com/uzcode/uzcode/milestone/28 ("One company per IAM")
- **Issue:** #203
- **Related:** #204 (strategy notes), #205, #206, #207;
  [ADR-0003](ADR-0003-identity-and-access.md) (identity and access, which this follows),
  [ADR-0001](ADR-0001-network-zoning-and-cluster-topology.md) (the `staff` zone)
- **Replaced in part by:** [ADR-0008](ADR-0008-no-environment-no-action.md).
  uzcode.ai is for daily work too, not only for bootstrapping; what's on it
  belongs to each environment's owner, not all to Clusterlean; a cluster gets
  an IAM of its own with a deployment of its own, not from day one; and a grant
  has a scope, the environment. The parts it replaces are marked below. The
  rest stands: IAM found by its endpoint, your own domain, the owner tier, no
  climbing, and the audit trail.
- **Replaces:** the tenant design of the closed milestone "Tenants: every grant has a scope"

## Context

ADR-0003 gave us one IAM (`lib/iam`, at iam.clusterlean.com) with
groups, roles and permissions, nothing allowed by default. It left open
who else lives in that IAM. The tenant design that followed answered
"everyone": tenants, platform roles and projects, every grant carrying a
scope, so many companies could share iam.clusterlean.com.

That's not what uzcode.ai is for (#204):

- uzcode.ai belongs to Clusterlean AB. We run Clusterlean on it and
  develop the platform on it, recursively. Nobody else gets a shell on
  anything there.
- People get an account on uzcode.ai so we can bootstrap their cluster:
  they add their hosts and their Hetzner or UpCloud keys, and we bring
  uzcode up on their own domain. To reach their hosts we need to know who
  they are, and someone has to be answerable for what happens.
- Once bootstrapped, their cluster doesn't need uzcode.ai at all. If
  Clusterlean stopped tomorrow, no customer's cluster would stop.
- The whole source is free. A company that wants an IAM runs its own,
  from the same code, on its own endpoint.

What's there today:

- The API already takes its IAM from `IAM_URL` (`UZCODE_AGENT_IAM_URL`,
  `lib/api/src/config.rs`), defaulting to `https://iam.clusterlean.com`,
  and the console role sets it from `iam_host`
  (`lib/uz/src/kube/roles/console.rs`). IAM itself is a kube role of its
  own (`lib/uz/src/kube/roles/iam.rs`), so any cluster can run one.
- Some console pages still name iam.clusterlean.com in their text
  (`lib/console/src/pages/login.tsx`, `src/lib/login.ts`).
- `iam.manage` is flat: anyone holding it (group `staff`) can grant
  anything, `staff` included, so any staff member can make anyone staff.
- `uz-iam iam grant/revoke/passkey`, run on the database through
  `kubectl exec`, is how the first staff member is made and the way back
  in when the passkeys are lost. Unlike the management API (`audit` in
  `lib/iam/src/server/routes/manage.rs`, target `iam::AUDIT`), it leaves
  no trace.

## Decision drivers

1. A customer never depends on Clusterlean's infrastructure, or on
   Clusterlean being around, to run their systems (ADR-0003's driver 5,
   taken all the way).
2. Nobody at Clusterlean can see into a customer's identities.
3. No data lock-in and no privacy breach, ever: losing one of those is
   losing all of them, only later.
4. One small team: build what a real user needs now, not the shape a
   bigger company might want one day.
5. Power is held by someone answerable, and every use of it shows up
   somewhere.

## Considered options

| Option | Summary | Outcome |
|---|---|---|
| A. Multi-tenant iam.clusterlean.com | Tenants, platform roles and projects; every grant scoped; customers' identities on our IAM | Rejected: customers would depend on our IAM and trust us with their people; a scope on every grant for a need nobody has |
| B. No accounts on uzcode.ai at all | Bootstrapping by a token or a CLI only | Rejected: we must know whom we're acting for on someone's hosts, and someone has to be answerable |
| C. One company per IAM, pluggable by endpoint | uzcode.ai is Clusterlean's; each customer runs its own IAM from the same source; tiers inside one IAM | **Chosen** |

## Decision

### Mono-tenant

> **Replaced by [ADR-0008](ADR-0008-no-environment-no-action.md).** uzcode.ai
> has environments, each its owner's, and Clusterlean's is one of them. What
> stays: nobody gets into Clusterlean's without a grant from someone who has it,
> and IAM itself has no tenants.

uzcode.ai and iam.clusterlean.com belong to Clusterlean AB, and
everything on them is Clusterlean's: its hosts, its clusters, its
people. Nobody outside Clusterlean gets a shell on anything there, and
iam.clusterlean.com hosts no other company's tenant.

### IDs on uzcode.ai are for bootstrapping and accountability

> **Replaced by [ADR-0008](ADR-0008-no-environment-no-action.md).** An account
> is for bootstrapping an environment, running it and working in it every day.
> What stays: the account says who asked and who answers for it, and a cluster
> keeps running without uzcode.ai.

An identity on uzcode.ai (at iam.clusterlean.com) is what lets us
bootstrap someone's cluster: they make an account, add their hosts and
their Hetzner or UpCloud keys, and we bring their cluster up on their own
domain. The identity says who asked and who answers for it.

It is not their cluster's identity. Once bootstrapped, their cluster
doesn't need uzcode.ai at all.

### One company per IAM, pluggable

> **Replaced in part by [ADR-0008](ADR-0008-no-environment-no-action.md).** This
> is how it is for whoever runs a deployment of their own. On uzcode.ai the
> account at iam.clusterlean.com is the default, and a cluster bootstrapped
> there gets no IAM of its own: the third point below no longer holds for it.

- A customer runs its own IAM, from the same free source, on its own
  endpoint (`iam.theircompany.com`). Nobody at Clusterlean can see into
  it: its database is on their hosts.
- Everything that uses IAM finds it by its endpoint: `IAM_URL` in the
  API, set from `iam_host` by the console role. The console names the
  IAM it was given, not iam.clusterlean.com.
- A cluster uzcode.ai bootstraps gets its own IAM from day one (#205):
  the `iam` kube role on the customer's domain (`iam_host`), with the
  person who asked for the cluster as its first owner (`iam_owner`): IAM
  makes them owner as soon as they sign up, while nobody is, through the
  same audited path as `uz-iam iam grant` (below). A console needs its
  cluster's `iam_host`; there's no falling back to iam.clusterlean.com,
  and the API's `IAM_URL` defaults to `https://iam.<the console's domain>`,
  never to ours. Moving to another domain later changes the endpoint, and
  no data passes through us.

### Customers bring their own domain

Everything customer-specific, their domain first, is a value they give us
(the cluster's variables), not something we lend them. We don't hand out
starter names under a domain of ours: a name we lend is a debt, since
their passkeys, links and certificates get bound to it and moving off it
later is hard. Exceptions that make a setup easier are made explicitly,
one by one, when they come up (#205).

### No tenancy until someone needs it

> **Replaced in part by [ADR-0008](ADR-0008-no-environment-no-action.md).**
> Someone needs it now: a grant is in an environment, and that lives in the API.
> `lib/iam` still has no tenants, no platform roles and no projects, and its own
> roles have no scope.

`lib/iam` may grow tenants, groups made at run time and service accounts
later. Today nothing uses them, so we don't build them: no scope on a
grant, no platform roles, no projects. One IAM holds one company's
identities, and ADR-0003's groups, roles and permissions are all it
needs.

### Tiers inside one IAM

`iam.manage` stops being one flat power (#206):

- A role **`owner`** sits above `staff`: everything staff hold, and a
  permission of its own, `iam.grant_privileged`, staff-only like `iam.manage`: it's in
  ADR-0001's `staff` zone and a passkey touch opens it (`iam::STAFF_ONLY`,
  `iam::TOUCH_HOURS`). Only it grants or takes away `staff` and `owner`,
  or changes who is in group `staff`.
- **Nobody grants more than they hold.** A grant of a role, or a place in
  a group, is refused when it carries a permission the granter doesn't
  hold themselves. No climbing.
- The management API enforces it (`iam::may_change`), so `uz iam`, which
  goes through it, does too. `uz-iam iam` on the database has no caller
  to weigh: it stands above the tiers, since it's how the first owner is
  made and how one gets back in, says so when it makes a change only an
  owner could, and leaves a trace like every way in (below).
- Seeded by migration, like the other roles. hamed.ghasemzadeh@clusterlean.com
  holds `owner` on iam.clusterlean.com; in another company's IAM, the person
  it was set up for does.
- An environment has an `owner` too, with the same rules inside it
  ([ADR-0008](ADR-0008-no-environment-no-action.md)). It's another role: IAM's
  `owner` opens no environment.

### Every way in leaves a trace

The `uz-iam iam` path on the database (`kubectl exec` into the iam pod)
is there for two things: making the first owner, and getting back in
when every passkey is lost, or the authenticator app and its recovery codes
are (`uz-iam iam app`, #300). It is audited like the management API (#207):

- every change it makes is a line under `iam::AUDIT`, with the same
  fields as the API's (who: `uz-iam (kubectl exec)` with the pod and the
  OS user; what; how it went), so it lands in the logs with the rest;
- the grant itself records where it came from (`granted_by`), so
  `iam show` says so;
- any break-glass line raises an alert, since it should be rare.

There is no way in that leaves nothing behind.

### GDPR, only what's required

> **Replaced in part by [ADR-0008](ADR-0008-no-environment-no-action.md).** A
> provider key stays until an owner of its environment removes it, once the code
> and the privacy notice say so together. Until then the retention below holds.
> And people on uzcode.ai have their accounts with us, not in an IAM of their
> own.

Clusterlean is the controller of the account data on uzcode.ai and of
what people give us to bootstrap their cluster (their hosts, their
provider keys). For that, and only that:

- a privacy notice saying what we keep, why, and for how long;
- a stated retention: bootstrap data goes once the bootstrap is done or
  abandoned; account data stays while the account does;
- a user can see, export and delete their own account.

Customers' data lives on their own hosts, in their own IAM, not with us,
so there is nothing more of theirs for us to govern.

## Order of work

1. This ADR (#203).
2. The audited break-glass path (#207), so making owners leaves a trace.
3. `owner` and no climbing (#206).
4. A bootstrapped cluster's own IAM (#205).
5. The privacy notice, the retention, and seeing, exporting and deleting
   an account: a follow-up milestone, not this one's goal.

## Consequences

For whoever runs their own deployment these still hold. On uzcode.ai, ADR-0008's
do: we have its users' accounts and provider keys, and answer for them.

### Good

- A customer's cluster, and its people, never depend on Clusterlean's IAM
  or on Clusterlean at all.
- No customer identities on our side: less to leak, less to answer for,
  less GDPR.
- No tenant code to write, test and secure before anyone needs it.
- Granting has tiers: a staff member can't make anyone staff, and nobody
  hands out what they don't hold.
- Every way in shows up in the audit log, the break-glass one too.

### Bad

- Every customer runs one more service (IAM and its database), and its
  upgrades are theirs. We ship it as part of the bootstrap to keep that
  cheap.
- A person who works with several companies has one identity per
  company, not one across them.
- Helping a customer with their IAM means they let us in; we can't look
  ourselves.

### Risks and mitigations

| Risk | Mitigation |
|---|---|
| The owner locks themselves out when `owner` deploys | `owner` granted and checked with `iam show` before the deploy (#206); the audited `uz-iam` path stays for getting back in |
| Break-glass used quietly | Every `uz-iam iam` change is in the audit log and raises an alert (#207) |
| A customer's cluster quietly still points at iam.clusterlean.com | Bootstrap sets `iam_host` to the customer's own; the console e2e journey checks their IAM answers (#205) |
| Something hardcodes iam.clusterlean.com | Code reads `IAM_URL`; the console's text follows the IAM it's given |
| Bootstrap data (provider keys) kept longer than needed | A stated retention, and deleting it when the bootstrap is done |

## Revisit when

- Someone needs more than one company in one IAM (a reseller, a group of
  companies): look at tenants again, built in `lib/iam`. *People from many
  companies have an account on uzcode.ai: ADR-0008 answers that with
  environments, in the API.*
- A customer needs service accounts or groups made at run time.
- People want one identity across the companies they work with
  (federation between IAMs, rather than one shared IAM).
