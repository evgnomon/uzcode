<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# ADR-0006: The vault, mail and the metrics UIs answer only on the mesh

- **Status:** Accepted
- **Date:** 2026-12-29 (rewritten 2026-12-30: an address of their own instead
  of port 8443, mail as a whole, and the workspace zone let in)
- **Deciders:** Platform team
- **Work package:** WP-32
- **Related:** [ADR-0001](ADR-0001-network-zoning-and-cluster-topology.md)
  (the zones; its Amendment 6 defines the **cluster owner** and who may start a
  pod), [ADR-0007](ADR-0007-uzcode-clusterlean-and-names.md) (which name goes
  where)

## Words used here

- **Cluster owner:** the organization a uzcode cluster belongs to, which runs
  it and answers for it. Defined in ADR-0001, Amendment 6. uzcode is open
  source and any company can be one. The decision below is for every cluster
  owner. The names and machines in it are examples from one of them:
  Clusterlean AB, which owns the cluster `core`.
- **Mesh:** the cluster owner's WireGuard network. A device is on it when the
  cluster owner added it.
- **Bastion:** the mesh's gateway to the cluster.
- **Internal site:** a site for the cluster owner's own people and agents.
- **Staff address:** the public IP that internal sites, and nothing else,
  answer on.

## Context

A cluster owner runs things on its cluster that only its own people use: the
password vault, mail, metrics and logs. What we want for them:

- Plain names, with no port to remember: `https://vault.clusterlean.net`,
  `https://mail.clusterlean.net`, `https://obs.clusterlean.net`.
- Nobody reaches them without being on the mesh. That includes reading and
  sending mail.
- One exception: the workspace zone. Its pods work for the cluster owner and
  need the same services. They're inside the cluster already, so they don't go
  around through the bastion.

What `core` does today, seen from outside with `uz kube exposure` on
2026-12-30. The edge has four public addresses: the Floating IPs of the two
ingress nodes, which the names point to, and the nodes' own. All four answer
the same.

| Thing | Where it answers | Public? |
|---|---|---|
| Vault (`vaultwarden`) | `https://vault.clusterlean.com` | **Yes**, the whole site |
| Mail's web port (`mail`, Stalwart): admin, JMAP, CalDAV, CardDAV | `https://mail.clusterlean.net` | **Yes**, logins included |
| Mail for people: 465, 587, 993, 995 | Every edge address, whatever the name | **Yes**, and all four take logins |
| Mail from other servers: 25 | Every edge address, whatever the name | **Yes**, as it has to be. Seen in the edge's log, not by the command: the network it ran from lets nobody out on 25 |
| DNS: 53, UDP and TCP | Every edge address | **Yes**, as it has to be. It answers for its own zones only |
| Metrics and logs (`obs`) | In the cluster; `uz forward obs` | No. They have no login, and no name on the edge |
| Staff paths of IAM and the API | Port 8443 of their own names | No. From outside, 8443 times out on all four addresses, for every name |

The other names on the edge are the public sites: IAM, the forge, the registry,
S3, the console and its API, and the websites. They answer on 443, and on 80
with a redirect to it (`archive.uzcode.ai` and `archive.usecode.dev` answer 80
with a 404).

These domains have the cluster's mail server as their MX, all as
`10 mail.clusterlean.net`. They're also exactly the domains Stalwart takes mail
for, so these are the records that move in section 5:

- `clusterlean.net`
- `idiomatic.rs`
- `rayafan.ir`
- `usecode.dev`
- `uzcode.ai`

`clusterlean.com` and `evgnomon.org` get their mail at Microsoft, and
`clusterlean.org` at its registrar.

Port 8443 works like this: the ingress nodes' firewall drops a new connection
that isn't from a bastion or the cluster, and Envoy then takes the bastions'
addresses only. The first version of this ADR put the internal sites there
too. Three things were wrong with that:

- The port is in every URL and in every app's settings.
- It called for keeping workspaces out, and they need these services.
- "From the bastion's address" isn't quite "from the mesh". A program on the
  bastion, or an SSH tunnel through it, has the same address.

And the way in for a day without the bastion, `uz forward vaultwarden`, doesn't
work. The Service's port is the mTLS gate, which drops a plain connection, and
a port-forward to the pod's own port is refused. The likely cause is gVisor:
the forward looks for the port in the pod's network namespace on the node, and
the app listens inside the sandbox.

## Decision

### 1. Who gets in

| From | Internal sites | How |
|---|---|---|
| A device on the mesh | Yes | Through the bastion, to the staff address |
| A pod in the `workspace` zone | Yes, all of them | Straight to the edge inside the cluster, by the same names |
| `vault-sync` | The vault only | Straight to the vault's gate (ADR-0001, Amendment 4) |
| Pods that send mail (IAM, the forge, the vault) | Mail's submission only | Straight to the mail server, as today |
| CI jobs, every other pod | No | |
| The bastion itself, SSH tunnels through it | No | |
| The internet | No | |

Getting in is not logging in. The vault and mail ask for a login as before. The
metrics and logs have none, so whoever is let in can read them. That's fine for
the workspace zone, because only the cluster owner's own people and agents have
a workspace (ADR-0001, Amendment 6), and any workspace may drive.

### 2. A staff address

The edge gets one more public IP, which only internal sites answer on:

- It's a Floating IP, so it can move between ingress nodes.
- It has a Service of its own in front of the Envoys, with only the ports
  internal sites use: 443, and mail's 465, 587, 993 and 995. The public sites
  never answer on it, and internal sites never answer on the public addresses.
- Inside, internal sites have listeners with port numbers of their own, not
  8443. So letting a workspace in to them doesn't let it in to IAM's staff
  paths.
- An internal name's DNS record is the staff address, so mesh devices and
  workspace pods use the same name and certificate, with no second DNS view.
- Certificates come by DNS-01. Nothing about an internal name needs port 80.

The address is a setting of the cluster (`staff_ip`), like the names. Nothing
in uzcode's code names a cluster owner's domains or addresses.

### 3. Only the mesh, with locks that fail shut

1. **The ingress nodes' firewall** drops every new connection to the staff
   address that isn't from a bastion, on any port. No "or from the cluster"
   here, unlike 8443.
2. **The bastion** passes on to the staff address only what came in over the
   mesh interface. What starts on the bastion itself, SSH tunnels included, is
   dropped there.
3. **A NetworkPolicy** on the Envoys opens the internal listeners to the
   bastions and the `workspace` namespace, and to no other pod.
4. **Envoy** checks the source again for each internal site.

An internal site isn't published until every ingress node says its firewall
holds lock 1, the way nodes already report on the staff port
(`uzcode.ai/staff-from`). A cluster with no bastion or no staff address gets no
internal sites: `uz kube sync` says what is missing, and doesn't fall back to a
public one.

### 4. Every site says what it is

`Site` gets an exposure that has to be chosen: `Public`, `Staff { paths }`
(some paths on 8443, as IAM and the API have today) or `Internal`. A role with
a web page and no exposure doesn't compile. A UI without a login is `Internal`.

### 5. Mail is split in two names

One name can't lead to the staff address for people and to the public ones for
other mail servers. So:

| Name | Reached from | What |
|---|---|---|
| `mail.clusterlean.net` | The mesh and workspaces | Web pages and admin, JMAP, CalDAV, CardDAV, IMAP and POP (993, 995), sending (465, 587) |
| `mx.clusterlean.net` | Anyone | Port 25, for other mail servers to deliver to. No mailbox login is offered on it |

What a mail server needs from the public stays:

- **In:** port 25 on the `mx` name, with STARTTLS and a certificate for that
  name. The MX record of every domain the server takes mail for points to it.
- **Out:** the server delivers to other servers' port 25 from the cluster's
  egress addresses, as today. Their reverse DNS and the name the server greets
  with have to keep matching.
- **DNS:** SPF, DKIM and DMARC records, and the MTA-STS policy if a domain has
  one. The policy is a page others fetch, on a public name of its own, and has
  to list the `mx` name.

The order matters, or mail is lost: the `mx` name answers first, then the MX
records move, and `mail.` goes to the staff address only once the old records
have expired from caches.

### 6. The vault

- `vaultwarden_host` becomes `vault.clusterlean.net` and `DOMAIN` follows it.
  Invitation links open only on the mesh or in a workspace.
- People log out of their apps once, and in again with the new server URL.
  The data stays where it is.
- `vault.clusterlean.com` keeps answering for a few days, with the end date
  announced, and is then closed, record and certificate too. It isn't
  redirected, since that would keep it on the internet.
- It moves last, and not before `uz forward vaultwarden` works with the bastion
  switched off.

### 7. What stays as it is

IAM's login, the forge, the registry, RustFS's S3 API and the sites are public.
IAM's and the API's staff paths stay on 8443, for the bastions only.

## Considered options

| Option | Good | Bad | Outcome |
|---|---|---|---|
| A. Port 8443 on the public addresses | Runs today, costs nothing | The port is in every URL; a phone's WireGuard app can't route by port | Rejected |
| B. DNS gives the bastion's mesh address | Plain names, no extra IP | Some home routers drop DNS answers with private addresses; names tied to one bastion; pods need another way in | Rejected |
| C. A staff address | Plain names; the firewall rule is one address; same names for devices and pods | One more IP to pay for and look after; the most to build | **Chosen** |

All three end at the same edge behind the same kind of check, so none is more
closed than the others by itself. C makes the check the simplest to get right.

## Plan

Each step closes nothing before its replacement works.

1. **See what's public:** `uz kube exposure`, run from outside (WP-37).
2. **The `Internal` exposure** in `envoy_gateway`, with DNS-01 (WP-38).
3. **The staff address:** the IP, its Service, the firewall, the bastion's
   rules and the workspace zone's way in (a package of its own).
4. **`uz forward` works for pods on gVisor** (a package of its own).
5. **`obs`,** which is new, so nothing can break (WP-39).
6. **Devices:** every computer that needs the sites is on the mesh. A phone
   joins with the WireGuard app (WP-42).
7. **Mail:** the `mx` name, the MX records, then `mail.` (WP-40).
8. **The vault** (WP-41).
9. **Proof that it holds,** daily (WP-43, WP-44). These must fail: the
   internet, a CI job, a pod outside the workspace zone, the bastion itself.
   These must work: a mesh device and a workspace pod.
10. **Clean up:** the old names go, and the README says how a cluster owner
    sets this up with its own names (WP-45).

## Consequences

### Good

- The logins of the vault and of mail aren't on the internet. A password list
  has nothing to try them on, and a bug in them is out of a stranger's reach.
- Names are plain and the same everywhere: on a laptop, a phone, in a
  workspace.
- Public and internal sites are on different addresses, so a mistake in one
  site's routes doesn't put it on the other side.
- Another cluster owner gets the same with its own names and two settings.

### Bad

- No mesh, no mail: a phone or a colleague has to join it to read mail.
- The bastion is in the way of everything internal. Without it there are the
  apps' cached copies, `uz forward`, and workspaces.
- One more IP, one more Service and one more firewall rule to look after.
- Whoever takes over a workspace can read all metrics and logs, and reach the
  login pages of the vault and mail.

### Risks and mitigations

| Risk | Mitigation |
|---|---|
| Mail is lost while the MX moves | The order in section 5; delivery tested from an outside server before and after |
| An internal site ends up public | The exposure is a required choice; not published until the nodes report the lock; the daily probe |
| Locked out of the vault with the bastion down | `uz forward vaultwarden`, tested with the bastion off before the vault moves |
| A logs or metrics page shows a secret | Secrets don't belong in logs; a login with IAM in front of `obs` is the next step |
| The staff address answers wider than meant | One rule for the whole address, any port, and the probe tries all of them |

## Revisit when

- The metrics and logs get a login through IAM.
- Not everyone with a workspace may read all logs any more.
- Someone has to read mail without the mesh.
