<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# ADR-0006: Vault, mail's web pages and the metrics UIs only through the VPN

- **Status:** Proposed
- **Date:** 2026-12-29
- **Deciders:** Platform team
- **Work package:** WP-32
- **Followed by:** [ADR-0007](ADR-0007-uzcode-clusterlean-and-names.md): the
  whole naming rule, with `.org` and uzcode.ai

## Context

Three things were asked for:

- The password vault (Vaultwarden) shouldn't be reachable by the public, only
  through the VPN, which in practice means through the bastion.
- The same for mail's web UI.
- Which other things should be like that? And a naming rule: `.com` for what
  the general public should know about, `.net` for the rest. Staff computers on
  the VPN (silvermoon, platinum) and the workspace zone should reach mail's web
  UI, the VictoriaMetrics UI and the like.

What the code does today (`lib/uz/src/kube/roles`; the private config repo that
holds the real names wasn't readable when this was written, so names below
come from the docs and defaults in the code, and step 1 checks them):

| Thing | Where it answers today | Public? |
|---|---|---|
| Vault (`vaultwarden`) | `https://<vaultwarden_host>` (the example is `vault.clusterlean.com`), through the edge, behind its gate, WAF on | **Yes**, every path. Signups are closed, but the login page, the API and the admin-less server are on the internet. |
| Mail web admin and JMAP/DAV (`mail`, Stalwart) | `https://<mail_host>/admin` and the rest of the web port, through the edge (`WEB_DOOR`) | **Yes**, the admin login is on the internet. The mail ports (25, 465, 587, 993, 995) are public on purpose. |
| VictoriaMetrics' vmui, VictoriaLogs' UI (`obs`) | In the cluster only; `uz forward obs` from a laptop | No, but there's also no VPN way: staff need `kubectl` for it. They have no login of their own, so they must never get a public route. |
| RustFS web console | In the cluster only; `uz forward rustfs` | No. Its S3 API is public on purpose (a proxy in front of a public site uses it). |
| IAM management API, `POST /servers/sync` | Already on the `staff` port (8443) only (ADR-0001, Amendment 3) | No. |
| Registry, Forgejo, IAM, the sites | Through the edge | Yes. They're what people use. |

We already have the machinery for "only through the VPN": the **staff port**.
On a site's own name, port 8443 is answered only to the bastions' Floating
IPs and the cluster itself (the ingress nodes' firewall drops anyone else, and
Envoy answers a stray with a 403). A mesh member's daemon steers `:8443`
through the bastion (`tcp:8443:kube-edge`), so from a staff computer
`https://<name>:8443/` just works. Today that listener serves a few paths of a
site (`envoy_gateway::Staff`, `StaffPath`). It can't yet serve a whole site, and
nothing says what a site's public listener should do instead.

## Decision

### 1. Three kinds of name

| Kind | Reached from | Zone (ADR-0001) | Name |
|---|---|---|---|
| `public` | Anyone | `untrust` through the WAF | `.com`: what the general public should know about. `clusterlean.com`, `iam.`, `git.`, the sites. |
| `internal` | Staff devices on the mesh, through a bastion, on port 8443 | `staff` | `.net`. No public listener at all. |
| `machine` | Other servers or the cluster itself | none | `.net`: the mail name (MX, SMTP and IMAP ports), name servers, the registry's push name. Public ports, but no one browses them. |

A `.net` name can still be public, as `mail.clusterlean.net`'s mail ports are:
the TLD says "this isn't a page to visit", not "this is closed". What closes a
name is its role being `internal`. A name moves between kinds by changing its
host and its role, nothing else.

### 2. Whole sites on the staff port

`Site` gets an exposure: `Public` (today's), `Staff { paths }` (today's path
split) or `Internal` (new). An `Internal` site has:

- an HTTPS listener on 8443 for its name, with its certificate;
- no listener on 443, and no port-80 route that redirects it. The name answers
  nothing from the internet;
- the same gate, the same WAF directives and the same `Staff::from` source
  list as today.

Certificates: cert-manager's `letsencrypt` issuer needs an HTTP-01 answer on
port 80 for a name. For an `Internal` site we use DNS-01 on the `.net` zone
instead, so no port-80 listener is left for a name nobody should reach. If
DNS-01 turns out not to be there yet, the fallback is a port-80 route that
answers only `/.well-known/acme-challenge/` and a 404 for the rest.

### 3. What moves, in this order

**Metrics and logs.** `obs.clusterlean.net:8443`, new, `internal`. These UIs
have no login, and logs can hold anything, so:

- the site is `Internal` from its first day: it never has a public listener;
- the UI is read-only (VictoriaMetrics' and VictoriaLogs' query pages, no write
  API on this name);
- a later step puts Envoy Gateway's OIDC filter with IAM in front (staff
  group), so the network isn't the only lock.

**Vault.** `vault.clusterlean.net:8443`, `internal`. The whole site, since a
vault is for a person at a device they've set up, and the Bitwarden apps take
a port in the server URL. Notes:

- `DOMAIN` becomes `https://vault.clusterlean.net:8443`, so invitation and
  verification links work. They only open on a mesh device.
- Everyone needs to log out and in again with the new server URL once. Their
  apps keep the last synced copy meanwhile, and nothing is lost.
- An old `.com` name isn't redirected (`moved` would answer on the internet):
  it serves for a few days as `also`, with the date in the notice, then it
  goes, record and certificate.
- A phone outside the mesh can't sync; the app shows its cached copy. That's
  the point. The ones who need it join the mesh.
- When the bastion is down, so is the vault, apart from the cached copies.
  The way around is `uz forward vaultwarden`, through `kubectl`.

**Mail's web pages.** `https://mail.clusterlean.net:8443/admin` and any webmail
the cluster runs. Mail isn't a whole-site move: mail clients, calendars and
contacts use JMAP, CalDAV, CardDAV and autoconfig on the same web port, and
those must stay public (as must the MTA-STS policy, which is served by a name of
its own, and anything an outside mail server fetches). So mail uses the
`Staff { paths }` split we have:

- `/admin` and its API on the staff port only; on 443 they get the 404 the
  app gives for what isn't there;
- `/jmap`, `/dav`, `/.well-known` and autoconfig stay on 443.

A later, stricter step moves JMAP/DAV to a `.net` name of their own too, once
we know no client depends on the current URL.

**Left as they are.** The mail ports, DNS, the registry's pulls, Forgejo, IAM's
login, RustFS's S3 API: they're what the public, or other servers, call.

### 4. Other candidates

To check one by one in step 1; none is decided here.

- **Forgejo's site administration** (`/admin`, `/api/v1/admin`): the same
  `Staff { paths }` split as mail's.
- **The registry's push side** (`PUT`, `POST`, `PATCH` and `DELETE` on `/v2/`):
  CI inside the cluster pushes, staff push from the mesh, nobody else needs to.
  Pulls of the public base image stay public.
- **RustFS's S3 API**, if no public proxy needs it any more.
- **Any future dashboard** (Grafana, Falco's UI, the autoscaler's status): a new
  role says `Internal` or says why not. The default for a UI that has no login is
  `Internal`.

### 5. Who reaches the staff port

- **Staff computers** (silvermoon, platinum and the others): mesh members.
  Their daemon's `tcp:8443:kube-edge` gateway already steers the port; DNS
  gives the name's public address, so there's nothing to set per site.
  Step 6 checks both machines end to end.
- **The workspace zone.** Workspaces hold a root shell for any user, on gVisor
  (ADR-0001, Amendment 2); their pods reach DNS, the internet and the edge's
  *public* ports only. They keep that: 8443 is not a public port, and the staff
  port's "the cluster" source must not let a workspace node's address in
  (step 7 checks the firewall and adds a network policy that says so). A person
  in a workspace reaches an internal UI the way they do today
  (`uz forward`, through `kubectl` and their RBAC) or from their own mesh device.
  If staff want the UIs from inside a workspace, that's an opt-in per user
  group, with its own source address, and not a new zone-wide rule. That is the
  one question left open, below.
- **Everyone else:** no way in, by design.

## Plan

Each step is one session and closes no door before its replacement is open.

1. **Look at what's public.** Run a probe from outside the mesh over every name
   the cluster serves and every port 80/443/8443: list what answers. It is kept
   as `uz kube exposure` (or an e2e step) so it can run again. The output is
   the table in "Context", checked against the real names.
2. **`Internal` sites in `envoy_gateway`.** The exposure on `Site`, the
   8443-only listener, DNS-01 for these names, unit tests and the check that no
   route for such a name exists on the public Gateway.
3. **`obs_host`.** The `obs` role serves vmui and VictoriaLogs' UI as an
   `Internal` site, read-only, behind a gate. Staff try it from silvermoon.
4. **Mail's `/admin` on the staff port.** `Staff { paths }` for the mail role,
   with JMAP/DAV/autoconfig checked from outside to still answer.
5. **Vault.** `vaultwarden_host` to the `.net` name as `Internal`, the old
   `.com` as `also` for a few days, then removed. `DOMAIN` and the invitation
   links follow.
6. **Staff devices.** silvermoon and platinum reach all three; a device that
   isn't a mesh member doesn't. Add a mesh member for each person who needs the
   vault.
7. **Workspaces.** Show from a workspace pod that 8443 is shut, and put it in
   a test (`netpol` and the ingress firewall's source list).
8. **Keep it that way.** The probe from step 1 runs daily from outside, and
   opens an issue like the e2e journey does if a name on the `internal` list
   answers on 443 or 80, or an 8443 answer comes to a non-mesh address. A new
   role with a web UI and no exposure set fails `uz kube sync`'s checks.
9. **Retire and write down.** Remove the `.com` DNS records for the three
   names, and put the naming rule in the README of `lib/infra`.

Later: Envoy's OIDC filter with IAM in front of the internal sites, so a staff
device on the mesh still needs a login, and a passkey for the vault's admin.

## Consequences

### Positive

- The three logins (vault, mail admin, and the metrics UIs, which have none)
  aren't on the internet. There's nothing for a scanner to find or a password
  list to try, and a bug in them is reachable by staff only.
- It's the staff port we already run, with the same firewall, the same bastions
  and the same audit trail. No new VPN, no new zone.
- The rule is short enough to remember: `.com` is for the public, `.net` isn't.

### Negative

- The vault and the admin need a mesh device, and with it the bastion. A phone
  off the mesh shows only its cached copy. Break-glass is `uz forward`.
- The URL carries a port (`:8443`), which people have to know once.
- Invitation links in mails to the vault open only on the mesh.
- The staff port's source list is the bastions' addresses: anyone on the mesh
  is "staff" to the network. Who may log in stays the app's decision, until the
  OIDC step.

### Risks and mitigations

| Risk | Mitigation |
|---|---|
| An `Internal` name gets a public route by a mistake in a role | Step 2's test and step 8's daily probe |
| Mail clients break when `/admin` goes | Step 4 only moves `/admin`; the probe checks JMAP, DAV and autoconfig |
| ACME fails for a name with no port 80 | DNS-01; the fallback keeps only the challenge path |
| Everyone locked out of the vault when the bastion is down | Cached copies; `uz forward`; a second bastion (ADR-0001) |
| A workspace reaches 8443 through the "cluster" source | Step 7 |

## Open questions

- Should staff users' workspaces reach the internal sites directly? The plan
  says no by default (above). Opt-in per group is the way, if yes.
- Should the registry's push side move now or with step 9's clean-up?
- Is a `.net` name for JMAP/DAV worth the break for mail clients, or are the
  paths enough?
