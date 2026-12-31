<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# ADR-0002: Nodes heal, rotate and scale themselves

- **Status:** Proposed
- **Date:** 2026-12-19
- **Deciders:** Platform team
- **Milestone:** https://git.clusterlean.com/uzcode/uzcode/milestone/13
- **Related:** [ADR-0001](ADR-0001-network-zoning-and-cluster-topology.md) (zones), #52

## Context

`core` (ADR-0001) runs on eleven hand-made servers: `cp-1..3`,
`ingress-1..2`, `worker-1..2`, `workspace-1` and `ci-1` on Hetzner, and
`bastion` on UpCloud. Each was made with `uz vm create`, set up with
`uz daemon install`, joined with `uz kube enable`, and has a file in
`inventory/host_vars`. When one dies, someone notices, makes a new server
and runs `uz kube replace`. Nothing upgrades the OS, nothing adds a node
when CI queues up, and nothing removes one when it's idle.

Where they sit matters as much as how many there are. Two of the three
controllers are in `nbg1`, so losing that location loses etcd's quorum.
Seven of the ten Hetzner servers are in `nbg1`. Every address the outside
world knows (the edge's A records, MX, NS and glue, the bastion's
WireGuard endpoint, the API in kubeconfigs, the address mail leaves from)
is a server's own primary address, so replacing that server changes
something outside the cluster: a DNS record, a peer, a kubeconfig, a PTR.

What we want instead: kill any node, forcefully or gracefully, and a
replacement comes up by itself, on the same addresses, with every role
served the whole time. Upgrades and moves between providers are the same
replacement, done on purpose. Workers, `ci` and `workspace` follow the
load.

## Decision drivers

1. Every role stays served while any one node is replaced, planned or
   not, and while one location or one provider is down.
2. No manual step: not for a dead node, not for an upgrade, not for load.
3. Nothing outside the cluster changes when a node does: DNS, glue, PTR,
   SPF, peers, allow-lists and kubeconfigs keep pointing at the same
   addresses.
4. Data never gets stranded or silently moved: a volume bound to a place
   is only used from that place, and data leaves a place only by being
   copied on purpose.
5. Admin access still doesn't depend on the cluster it manages (ADR-0001,
   option D).
6. One small team: no second control plane, no extra standing service
   outside the cluster, and the user config stays the source of truth.

## Considered options

| Option | Summary | Outcome |
|---|---|---|
| A. Keep hand-made hosts, script the replacement | `uz kube replace` run by a person or a cron job | Rejected: needs someone (or the control node) to notice and act |
| B. Kubernetes Cluster Autoscaler with the Hetzner provider | Upstream autoscaler, one provider per instance | Rejected: workers only, one provider, no controllers, bastion, Floating IPs, fencing or rotation |
| C. Cluster API (CAPI) with Hetzner and UpCloud providers | Machines and MachineDeployments | Rejected: a management cluster or a self-hosted pivot, a large surface, no UpCloud provider we'd trust, and it still doesn't cover the bastion or Floating IPs |
| D. Provider-managed node pools | Hetzner/UpCloud managed Kubernetes | Rejected: gives up the hardened k3s of ADR-0001 and ties a pool to one provider |
| E. Our own autoscaler, in the cluster, driven by groups in the user config | A Rust controller (kube-rs) using the provider crate | **Chosen** |

## Decision

**Every node is in a group, and a group keeps itself at its size.** A small
controller of our own, the autoscaler, runs in the cluster and does
everything a person does with `uz vm create` and `uz kube replace` today.

### What we keep

Every role has something serving it while any one node is replaced,
planned or not, and while one location or one provider is down.
Planned replacements add first: the new node is Ready before the old one
is drained. The few things that exist only once (a single-pod volume, a
Floating IP) move after the new node is Ready, with a bounded gap.

### Groups

Groups are the source of truth, in the user config (a `groups:` section,
delivered to the cluster as a ConfigMap by `uz kube group apply`, taken
back by `uz kube group save`, #90). Nodes are not in `inventory/host_vars`
any more. A group has:

- `name`, `role` (`controller`, `worker`, `ingress`, `bastion`) and `zone`
  (ADR-0001's `worker`, `ci`, `workspace`, ...);
- `providers` in order of preference, a server type per provider, an
  image, and `locations` to spread across;
- `size`, or `min`/`max` for groups that follow the load;
- `idle` (default 30 min), `dead_after` (short for workers, 10 min for
  controllers), `max_age` (default 30 days) and an optional
  `rotate_window`;
- Floating IPs, each with what it's for (`ingress`, `bastion`, `api`,
  `egress`);
- settings hosts carry today, like the API's allow-list (#60) and the
  Go memory limit k3s runs with (`memory_limit`: a size, a share like
  `60%`, or `off`; left out, 60% of a controller's memory, #252).

Every node is disposable: controllers, workers, `ci`, `workspace`, ingress
and the bastion. A node killed forcefully (its server is gone, or it's
NotReady past `dead_after`) or gracefully (drained, or its Node deleted) is
replaced. A node the autoscaler removes because it's idle isn't a death
and isn't replaced.

### Placement: groups span locations and providers

Groups spread across locations and providers on purpose, so one data
center or provider going down leaves every role served. Some things are
bound to a place and can't follow a node anywhere, and the autoscaler
knows them before it makes or removes a node (#105):

- a Hetzner Volume to its location, an UpCloud storage to its zone, and
  each only to its own provider's servers;
- a Hetzner Floating IP to its network zone (`eu-central`: `fsn1`,
  `nbg1`, `hel1`), an UpCloud floating IP to its zone;
- etcd's members to different locations, one controller per location.

Every node carries `topology.kubernetes.io/region` (its location),
`topology.kubernetes.io/zone` and `uzcode.ai/provider`. A node holding
bound volumes is replaced in a location they reach. Capacity fallback
(the next location, then the next provider) only goes where nothing gets
stranded. A location holding volumes bound to a group's pods always keeps
a schedulable node of that group. New claims bind where their pod lands
(`WaitForFirstConsumer`), so new data follows the spread. Data leaves a
location by being copied (`uz kube volume move`, #106), never by the
autoscaler on its own.

### Rotation

Rotation replaces out-of-date nodes one at a time per group, new before
old (#102). A node is out of date when its group's template (image,
server type, provider, location) hashes differently from the one it
carries, when it's older than `max_age`, or when `uz kube group rotate`
marks it. It's how we upgrade the OS and how we move between providers.
A node holding a volume is replaced in the volume's location even when
the template names another; a node with local volumes isn't rotated and
is reported until its data moves.

### Load scaling

Workers, `ci` and `workspace` follow the load; controllers, ingress and
the bastion have a fixed size.

- **Up** on Pending pods marked unschedulable, for the group whose node
  would fit them, in the location their volumes need, up to `max` (#94);
  and on CPU or memory pressure that lasts a few minutes, in the location
  with the fewest of the group's nodes.
- **Down** after `idle` (30+ min) with only DaemonSets left, never below
  `min`, never a node with local volumes, never the last node of a group
  in a location with bound volumes, never one that breaks the spread
  (#95). Cordon, drain (PDBs respected), then delete; a drain that doesn't
  finish is undone and tried later. A pod annotated
  `uzcode.ai/keep-node: "true"` keeps its node, and so does a workspace
  (`uz ws`, #136): it asks for nothing, but someone may be in it.

### Dead nodes are fenced

Before a dead node's pods move, the autoscaler powers its server off
through the provider, then taints the Node
`node.kubernetes.io/out-of-service:NoExecute`. Pods and volumes then move
at once, not after the 5 + 6 minutes Kubernetes waits on its own, and
never with two writers on one volume (#93).

### Controllers

Controllers are a group of three, one per location, so one location going
down never takes quorum (#101). Rotation is add first: a fourth etcd
member joins and is healthy, then the old member is removed and its
server deleted. A dead controller's member is removed first, then the new
one joins (#124): fenced, its member removed through k3s, its server and
Node deleted, a new one in the location it left. Never two controller
changes at once, never one that would lose quorum: no member is powered
off or removed while the Ready voters left aren't a quorum of etcd's
members. After a reset, the controller that did it says when on its
Node, and the controllers made before it, no members any more, go one at
a time.

Lost quorum recovers by itself (#104): a controller that sees no quorum for
10 minutes and is the only one left resets the cluster on its own data,
or from the newest etcd snapshot in object storage outside the cluster
(#103); the autoscaler then brings the rest back. With no controller left,
`uz kube restore` on the control node makes one from the newest snapshot
(#126): the same cluster id, API address and allow-list, with the server
token from the recovery kit. It reads which cluster the snapshot is before it
makes anything, and refuses while a controller of it is still there: a server
its provider says is on, silent or not. Nodes that joined through the lost
controllers know no other, and more than half the nodes missing at once looks
like a network fault to the autoscaler, so the restore deletes the Nodes that
aren't back in 3 minutes and the autoscaler replaces them.
`lib/uz/scripts/restore-test.py` tests it on a cluster it makes for that,
three controllers and a worker at Hetzner with a bucket of their own. On
2026-12-31, with every controller deleted, the API answered on its old address
after 1m 59s, and all three controllers and the worker were back after 12m 54s.

The snapshots (#103) are k3s's own: every controller takes one every hour
and uploads it to a bucket in UpCloud's object storage (europe-1, off
Hetzner where the controllers run), which keeps a week of them. A snapshot
and the server token open every Secret, so the controllers' key, in the
kube-system Secret k3s reads, only puts and lists (#157): it can't read or
delete a snapshot. The bucket keeps every version of what's written to it
and its lifecycle expires them, not k3s; the read key a restore takes is
never in the cluster (the vault, then the recovery kit, #156). Nothing is
encrypted on our side on top:
the Secrets in a snapshot stay encrypted with the cluster's key, and the
CAs and that key with the server token, which a restore needs. `uz kube
snapshot verify` restores one into a throwaway server to show it works.

### Two of everything that can run twice

Every role that can run twice runs twice, spread by location, with a PDB
(#107): CoreDNS first, then Envoy Gateway's controller, cert-manager, the
autoscaler, the console and its API. What can't (Forgejo, Stalwart,
RustFS: one pod on one volume) is moved on purpose, in its volume's
location, with a gap under 2 minutes (#108). console-db and the registry
become HA so they stop being single pods (#109, #110).

### Every address advertised outside is a Floating IP

Every address the outside world knows is a Floating IP (Hetzner Floating
IP, UpCloud floating IP), never a Primary IP. A Primary IP only moves
while its server is off, which turns every replacement into a full boot
of downtime; a Floating IP moves between running servers in seconds.
Nobody outside has to change anything when a node is replaced:

- **ingress**: web A records, MX, NS and glue (#100). Ingress is two
  groups of one, `ingress-a` and `ingress-b`, in different locations or
  providers, each with its own IP, so the edge stays served when one
  location or provider is down;
- **bastion**: your machines' WireGuard peers and every allow-list that
  names it (#100, #111);
- **api**: the address in kubeconfigs, held by a healthy controller and
  moved at once when it isn't (#112);
- **egress**: the address chosen traffic leaves from: mail's PTR, HELO
  and SPF, and third parties' allow-lists (#113). It's on no interface:
  the node holding it sends the IP's `traffic` (pods by namespace or
  labels, to ports or destinations) with it as the source, and every
  other node routes that traffic to the holder through an IPIP tunnel on
  the pod network, the replies coming back the same way. The autoscaler
  says on the holder's Node what goes out through it; uzcoded does the
  rest.

A new node takes its group's free IP once it's Ready; the IP is freed,
never deleted, when the node goes. Nodes only known inside the cluster
need none: they find each other through cluster membership (#92).

### The bastion

The bastion is a group of one like any other, but admin access must not
depend on the cluster (ADR-0001). Its WireGuard key, SSH host keys and
relay settings live in the vault in the user config. The autoscaler
replaces it add first, and `uz bastion replace` does the same from your
machine with no cluster at all (#111, #127). A replaced bastion keeps its
mesh key, its mesh address and its Floating IP.

It's no node. `uz kube group apply` delivers its bundle (mesh key and
config, firewall, SSH host keys; `uz bastion apply`) as a Secret, and
`save` takes the keys back into the vault. The bastion is the group's
server holding the group's Floating IP; when that server is gone, off or
out of date, the autoscaler makes another with the bundle and a one-hour
token whose only right is to check in: once its tunnel and sshd are up,
the new bastion writes its public keys into a ConfigMap, and only when
they match the vault's does the IP move to it and the old server go.
Its endpoint is the Floating IP, and what it passes on leaves from that
IP (SNAT), so the allow-lists that name it (`api_from`, `ssh_via`) hold
across a replacement without redelivering any.

`uz bastion replace` needs no cluster, so nobody checks in: it asks the new
server for a WireGuard handshake at its own address, which only the
vault's key can answer, moves the IP, and then goes through its own
machine's tunnel to the new server's SSH, with the vault's host keys. If
that fails, the IP goes back to the old server, which ran all along; if it
works, the old one is powered off and kept for a day at least
(`uz bastion replace back`, `remove-old`). A kept server has none of the
group's labels, so to the autoscaler the bastion is hand-made while the old
one holds the IP, and the old one no concern of its own after: it touches
neither. The vault runs on the cluster (ADR-0006), so when that's gone too,
the keys come from the recovery kit (`--bastion-bundle`).

It has no inventory host (#122): the group's `mesh` in groups.yaml keeps
its mesh address, public key, gateway and firewall, and the vault its
private keys under the group's name. `uz net mesh` takes it as a member
named like the group, on its Floating IP, reached over the mesh as root;
`uz net firewall` keeps its firewall there too.

### The autoscaler

A Rust controller (kube-rs) in this workspace, built as an image and
deployed by a `uz kube` role on the controllers: a DaemonSet, so a copy
runs on every controller and survives losing any location (a Deployment's
two copies ended up on one controller after a recovery, #98), a Lease so
only one acts, and an RBAC role for Nodes, Pods, PVs, Leases, its ConfigMap and its Secret
(#93). Provider tokens are a Kubernetes Secret delivered from the vault,
never printed. It talks to providers through one crate (#89), shared with
`lib/api`, pure Rust with rustls. Each decision is an Event on the
group's ConfigMap and a Prometheus metric; the console shows them with
each group's cost (#97).

### The mesh doesn't grow

The cluster's nodes already run without the WireGuard mesh: public
addresses as node addresses, pod traffic over flannel's WireGuard backend
(#99). New nodes join the same way. Hosts let each other in by cluster
membership, read from the Nodes with kube-proxy's credentials, not from
a list delivered by hand (#92). The mesh stays what it is: your machines
to the bastion.

### Joining

A new server joins on first boot (#91). Its cloud-init user-data installs
uzcoded from archive.evgnomon.org and hands it a short-lived, single-use
join bundle: the join token, live controller addresses, role, zone,
group, the zone's label and taint, and the group's secrets. uzcoded's
modules set the host up, as they do today; the control node delivers
nothing. If boot to Ready takes over 3 minutes, a pre-built image comes
next.

The join record is the bootstrap token's own Secret in `kube-system`,
labelled `uzcode.ai/join=<node>` and annotated with the node's zone, its
expiry and, once the provider has given them, the server's addresses.
Whoever makes the server (`uz kube group add` by hand, the autoscaler on
its own) writes it, since only they know the address before the server
is a Node. The controllers let a record's addresses through their
firewall until its node is there, then label the node's zone (a kubelet
can't) and delete the record, which is the token: single use. From then
on every host lets the node in because it is a Node (#92).

## Order of work

Each step only needs the ones before it:

1. This ADR (#88).
2. Foundations, side by side: the provider crate (#89); groups in the
   user config, delivered to the cluster (#90, taking in #60); etcd
   snapshots outside the cluster (#103); two of every system pod with
   PDBs (#107).
3. Nodes that join and are let in by themselves: join on first boot
   (#91), firewall by cluster membership (#92).
4. Placement (#105).
5. The autoscaler keeping groups at their size and fencing the dead
   (#93).
6. What moves with a node: Floating IPs for ingress and the bastion
   (#100), controllers (#101), the API's IP (#112), egress (#113), the
   bastion without the cluster (#111), single-pod services (#108),
   console-db (#109) and the registry (#110).
7. Rotation (#102), load scaling (#94, #95), quorum recovery (#104),
   volume moves (#106).
8. Moving `core` onto groups (#96: `ci` and `workspace` first, then
   workers #120, ingress #121, the bastion #122 and controllers #123),
   the console page (#97), and the end-to-end test that closes the
   milestone (#98).

## Consequences

### Positive

- A dead node, forcefully or gracefully, comes back without anyone
  stepping in, on the same addresses, in the place its data needs.
- One location or one provider going down leaves every role with two
  copies served, and etcd's quorum intact.
- The OS gets upgraded and nodes move between providers by the same
  replacement, so no server lives past `max_age`.
- CI bursts and workspaces get nodes in minutes and give them back when
  idle; we pay for what runs.
- `inventory/host_vars` stops holding cluster nodes; the groups say what
  should exist, and the cluster says what does.

### Negative

- One more controller of our own to write and keep, holding provider
  tokens: whoever gets its Secret can make and delete servers. It runs
  only on the controllers, next to etcd, which ADR-0001 already treats
  as the crown jewels.
- Floating IPs cost money and add a step to every node's network setup.
- Spreading across locations and providers puts volumes in more places,
  and cross-location traffic has more latency than inside one.
- Single-pod services still have a gap when their node goes, bounded but
  not zero, until they become HA.
- A group's settings (taints, labels, templates) are more config that can
  drift; `uz kube group save` after `apply` must change nothing.

### Risks and mitigations

| Risk | Mitigation |
|---|---|
| The autoscaler deletes healthy nodes (a bug, a split brain) | One leader by Lease; never two changes per group at once; add first; never below `min`; every decision an Event; the e2e test (#98) |
| Two writers on one volume after a false "dead" | Fence first: power off through the provider, then `out-of-service` |
| Losing quorum while replacing a controller | One controller change at a time; add the fourth member before removing one; one controller per location |
| A volume or Floating IP stranded by a move to another place | Placement (#105) only allows places that reach them; data moves only through #106 |
| The cluster is broken and nothing rebuilds the bastion | Its keys in the vault; `uz bastion replace` from your machine without the cluster (#111) |
| Lost provider token or a provider outage | Groups span providers; tokens live in the vault and are delivered again with `apply` |
| A provider out of capacity in a location | The crate tells capacity errors apart (#89); fallback to the next allowed location or provider |
| Join bundle leaked from user-data | Short-lived and single use, so a copy read later is worthless; pods of the untrusted zones can't reach the metadata address (ADR-0001, Amendment 2) |

## Open questions

- A pre-built image per provider, if boot to Ready takes over 3 minutes
  (#91).
- Whether ingress should move off ServiceLB to the Floating IPs directly,
  once each ingress group holds its own IP (#100).

## Revisit when

- We run more than one cluster: groups and the autoscaler may want to
  live outside each cluster.
- A provider offers managed node pools that keep ADR-0001's hardening.
- A third provider joins: the crate (#89) and placement (#105) grow with
  it.
