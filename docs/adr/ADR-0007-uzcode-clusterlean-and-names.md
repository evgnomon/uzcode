<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# ADR-0007: uzcode.ai is the platform, Clusterlean is a company on it, and which name goes where

- **Status:** Accepted
- **Date:** 2026-12-30
- **Deciders:** Platform team
- **Work packages:** WP-46 to WP-51
- **Related:** #204 (strategy notes);
  [ADR-0004](ADR-0004-one-company-per-iam.md) (one company per IAM),
  [ADR-0006](ADR-0006-internal-sites.md) (internal sites, whose naming rule this completes),
  [ADR-0008](ADR-0008-no-environment-no-action.md) (working on uzcode.ai, or on a deployment of your own)

## Context

uzcode.ai and Clusterlean grew up together, and from the outside it's hard to
tell them apart. Which one is the product? Who do you pay? Why is the source
free? Our own pages don't agree:

- clusterlean.com lists uzcode under "What we make", with a price.
- uzcode.ai has a pricing page of its own. It offers a free Individual plan
  and Team at €10, where clusterlean.com says a 7-day trial and then €10.
- That pricing page is part of the console, so every company that runs its
  own uzcode serves Clusterlean's prices.
- clusterlean.org, where we'd explain why we work in the open, is a domain
  seller's parking page.

Names have the same problem. ADR-0006 says `.com` is for what the public should
know about and `.net` for the rest. It has no place for `.org`.

## Decision

### 1. uzcode.ai is the platform

Think of the Linux kernel: many companies build on it and contribute to it,
and none of them sells it as theirs. uzcode is that for the environment we work
in.

- **What it does:** it creates an environment people can work in, and keeps
  all of it running. That is its whole mandate. git.clusterlean.com and
  iam.clusterlean.com are examples: Clusterlean's names, provided by uzcode.ai.
- **Who it's for:** Clusterlean and other companies. Each uses the copy that
  runs at uzcode.ai, with an environment of its own there, or runs its own from
  the same source, with its own IAM (ADR-0008). The servers are its own either
  way.
- **Who develops it:** Clusterlean, as a user and a contributor, with anyone
  else who wants to.
- **License:** open source under HGL.
- **Its own stakeholders:** they aren't all Clusterlean's, so it has its own
  name and site, and doesn't speak for Clusterlean.

What goes into it has to be **harmless or necessary**. Necessary: the
environment doesn't keep running without it. Harmless: whoever doesn't need it
pays nothing for it being there, in money, attention or risk. Anything else is
a product, and belongs to the company that wants it.

### 2. Why it's open

The long answer is https://evgnomon.org/posts/code-is-free-attention-is-not/.
The short one: a copy costs nothing, attention does.

If another company offered such a platform, we'd use it, and save our
attention for the products Clusterlean builds. None does, and this one doesn't
exist without us using it and contributing to it. So we keep it open: a problem
solved once stays solved, for us and for everyone else.

### 3. Clusterlean sells, uzcode.ai doesn't

Everything we charge for is offered on clusterlean.com: its price, its terms,
and the way to buy it. What's paid for is our attention (setting up, running,
answering when it breaks), never the copy.

uzcode.ai says what the platform is, how to run it and where the source is. It
can say that companies offer services on it and link to clusterlean.com, but it
carries no price. A price in the platform's code would be in every company's
copy of it.

The membership itself doesn't change here: accounts and paying stay on
iam.clusterlean.com.

### 4. Which name goes where

| Name | For | Examples |
|---|---|---|
| `clusterlean.net` | **The default.** What only staff need to know about. | `registry.`, `mail.`, `obs.` |
| `clusterlean.com` | What we want the general public to know about: the company, what it sells, what its users open. | `clusterlean.com`, `git.`, `iam.` |
| `clusterlean.org` | What we'd like to see other companies do too: contributing to free projects, and why. | `clusterlean.org` |
| `uzcode.ai` | The platform itself. | `uzcode.ai`, `api.`, `archive.` |

To pick one for something new:

1. Is it the platform's, the same for every company that runs it? `uzcode.ai`.
2. Is it something we do that we'd like other companies to do too? `.org`.
3. Do we want the general public to know about it? `.com`.
4. Otherwise, or when in doubt: `.net`.

**The name isn't access control.** It says who needs to know, not who may
enter. A `.net` name can answer publicly, as mail's ports do, and a `.com` name
can ask for a login. What closes a name is its exposure (ADR-0006), and nothing
may count on a `.net` name being unknown: names are public, in DNS and in
certificate logs.

**A `.com` name may map to a `.net` one**, by a CNAME or as what serves it. The
public gets the `.com` name, and the `.net` one stays our business.

ADR-0006's kinds stay as they are. `public` sites are now on `.com`, `.org` or
`uzcode.ai`; `internal` and `machine` names are on `.net`.

### 5. What clusterlean.org is

A small site about Clusterlean as a contributor, not as a seller:

- the free projects we contribute to, uzcode first but not alone, each with
  what we do there and a link to it;
- why we do it, in short, with a link to the post;
- how another company can do the same.

It is on `.org` and not `.com` because it isn't about our products, and not on
uzcode.ai because it isn't only about uzcode. It has no prices and no sales
form. It lists only work anyone can go and look at.

## Considered options

| Option | Summary | Outcome |
|---|---|---|
| A. uzcode as a Clusterlean product | One site, one brand, one price | Rejected: other companies would build on a competitor's product, and its other stakeholders would have no place in it |
| B. Our open source work on clusterlean.com | A page beside the services | Rejected: it reads as marketing for what we sell, and it isn't an invitation to others |
| C. Our open source work on uzcode.ai | The project tells the story | Rejected: we contribute to more than uzcode, and uzcode has more contributors than us |
| D. Platform, company and example apart | uzcode.ai, clusterlean.com, clusterlean.org, and `.net` for staff | **Chosen** |

## How this reads with ADR-0004

ADR-0004 says uzcode.ai belongs to Clusterlean AB. That is about the running
service: Clusterlean operates it and answers for it. This ADR is about the
project: the source, its name and what it's for.

What's *on* the running service isn't all Clusterlean's any more.
[ADR-0008](ADR-0008-no-environment-no-action.md) replaced that part: another
company can run uzcode itself, or have its own environment on uzcode.ai, where
Clusterlean's is one like any other. That costs nothing extra on uzcode.ai, so
section 3 holds: the one price is the membership of an account at
iam.clusterlean.com.

## Order of work

1. This ADR.
2. clusterlean.org: the site (WP-46), then live on core instead of the
   parking page (WP-47). *Done on 2026-12-31.*
3. clusterlean.com offers everything we charge for, with uzcode as the open
   platform (WP-48). Then the prices leave uzcode.ai (WP-49).
4. clusterlean.net stops serving a test page to the public (WP-50).
5. Every name in the three zones is checked against the rule, and the dead ones
   go (WP-51).

The internal sites' own moves to `.net` are ADR-0006's (WP-37 to WP-45). WP-45
writes the naming rule in `lib/infra`'s README, from this ADR.

## Consequences

### Good

- One answer to "who do I pay?": Clusterlean, on clusterlean.com. And one to
  "can I just take it?": yes.
- Another company can run uzcode, or offer services on it, without our
  prices or our brand in the way.
- A new name takes four questions, and the safe answer is the default.

### Bad

- One more site to write and keep up. A list of projects nobody updates says
  the opposite of what we mean, so it stays short.
- Someone ready to pay goes from uzcode.ai to clusterlean.com, one step more
  than today.
- Three endings for one company: people have to learn what each is for.

### Risks and mitigations

| Risk | Mitigation |
|---|---|
| `.net` gets taken for closed | Said above, and ADR-0006's daily probe checks what answers |
| "Harmless" lets anything in | It has to cost nothing to whoever doesn't use it; if that takes arguing, it's a product |
| clusterlean.org turns into advertising | No prices and no sales form; each project links to work anyone can check |
| uzcode.ai looks like nobody stands behind it | It says who develops it, and links to who offers services on it |

## Revisit when

- Another company contributes to uzcode regularly: who decides, and who holds
  the name, then needs an ADR of its own.
- Another company offers services on uzcode: uzcode.ai's link to
  clusterlean.com becomes a list.
