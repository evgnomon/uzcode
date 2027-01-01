<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# uzcode-autoscaler

Kill a node of your cluster, any way you like, and a new one takes its
place by itself, where its volumes are. That's this: a small controller
that runs on the controllers and keeps every node group
(`uz kube group`, ADR-0002) at its size.

- **Dead nodes come back.** A server deleted, powered off, NotReady past
  the group's `dead_after`, a Node deleted with `kubectl delete node`, or
  cordoned and drained: each is replaced.
- **Fenced first.** The dead node's server is powered off through its
  provider, then the Node is tainted `out-of-service` and its pods are
  deleted, so they and their volumes move at once instead of after the
  5 + 6 minutes Kubernetes waits by itself, and never with two writers.
- **In the right place.** The new node goes where the dead node's volumes
  can follow (a Hetzner Volume's location, an UpCloud storage's zone),
  falling back to the group's other places, or the next provider, only
  when nothing is stranded. `uz kube group` shows each group's places with
  the volumes bound to each, a place holding volumes with no node of the
  group, and why a node can't be placed.
- **Same address, new node.** A group's Floating IPs (`floating_ips` in
  `groups.yaml`; `uz kube group apply` makes the ones listed without an
  address) go to its nodes: a new node takes a free one the moment it's
  Ready, and one on a node that can't serve it (NotReady, off, cordoned)
  moves to another at once. A node going on purpose (drained, or its Node
  deleted) that holds one is replaced add first: it keeps serving until
  the new node has been Ready a minute, the IP moves, and only then is it
  fenced. An IP is taken off a server before it's deleted, never deleted
  itself. New nodes only go where all the group's IPs reach, and with a
  Hetzner IP the rest of its network zone (`fsn1`, `nbg1`, `hel1`) is the
  fallback when the group's own locations are full.
- **One address to send from.** An egress Floating IP (`for: egress`,
  with its `traffic`: pods by namespace or labels, to ports or
  destinations) moves the same way, and the node holding it carries what
  goes out through it (`uzcode.ai/egress`: the IP and the addresses of
  the pods each rule picks now). Every node's uzcoded sends that traffic
  through a tunnel on the pod network to the holder, which sends it from
  the IP. `uz mail configure` puts Stalwart's outgoing mail on one, and
  `uz kube egress` shows who holds what.
- **Follows the load.** Groups with `min` and `max` (workers, `ci`,
  `workspace`) grow when pods can't be scheduled: each pending pod is
  matched to the group whose new node would take it (zone, node
  selector, affinity, its requests against the server type, where its
  volumes are, its spread), and they're packed onto as few new nodes as
  hold them, up to `max`. A node already coming up counts, so nothing is
  made twice. When a group's nodes stay above 80% of their CPU or
  memory, by requests or by use (metrics-server), for 3 minutes, one
  more comes up where the group has the fewest.
- **Gives nodes back, slowly.** A node of such a group with nothing but
  DaemonSets on it (or pods a controller makes again elsewhere, asking
  for under 100m CPU and 128Mi together) for the group's `idle` (30m by
  default) is cordoned, drained through the Eviction API so
  PodDisruptionBudgets hold, and its server and Node deleted. One per
  group at a time, never below `min`, and nothing replaces it. A Job's
  pod never counts as idle, so no job is moved. It never takes a node
  holding a local volume (local-path or any PV pinned to it), the
  group's last node where a volume of its pods is, or one from a
  location that has fewer of the group's nodes than another. A drain
  that isn't done in 10 minutes, or a pod that mustn't move landing on
  the node meanwhile, is undone: the node is uncordoned and tried again
  after another `idle`. Annotate a pod `uzcode.ai/keep-node: "true"` (or
  cluster-autoscaler's `safe-to-evict: "false"`) and its node stays. A
  node running a workspace (`uz ws`) is never idle either: it asks for
  nothing, but someone may be in it, and nobody's SSH session is cut
  just to save a node.
- **Controllers swap without losing quorum.** `uz kube group remove cp-2`
  doesn't delete a controller: it marks it for replacement, and the
  autoscaler replaces it add first. A new controller joins etcd in a
  location that has none (the one the old one leaves, or another, so
  one location going down never takes quorum), with the cluster's
  server token, the API's allow-list and TLS names (each controller's
  uzcoded keeps them in `uz-autoscaler/controller-join`), and the API's
  Floating IP. Once it's been a Ready etcd voter for a minute and the old
  one holds none of the group's IPs, the old one is cordoned and drained,
  and, while the others alone are the group's size in voters, k3s
  removes its etcd member and its server and Node go. One controller
  change at a time: nothing moves while one is joining or a learner.
- **A dead controller comes back by itself.** One whose server is gone,
  or NotReady past `dead_after` (10 minutes for controllers), can't be
  added around: its etcd member still counts toward the quorum. So it
  goes first: it's fenced (powered off, tainted out-of-service), k3s
  removes its etcd member, its server and Node are deleted, and a new
  controller joins in the location it left (or another with none), the
  same way as above. Planned changes wait meanwhile. Nothing is touched
  while the Ready voters left aren't etcd's quorum, since powering a
  member off then could take it; that's when uzcoded's quorum recovery
  resets etcd on the last controller. After a reset, that controller
  says so on its Node (`uzcode.ai/etcd-reset`), the controllers made
  before it are no etcd members any more, and the autoscaler drops them
  one at a time and brings the group back to its size, one new
  controller at a time.
- **Rotates, new before old.** Change a group's image, server type,
  providers or locations in `groups.yaml` and `uz kube group apply`:
  every node made from the old template is out of date, and so is any
  node older than the group's `max_age` (30 days by default).
  `uz kube group rotate GROUP [NODE]` marks nodes by hand. One node per
  group at a time, its successor comes up first, where the old node's
  volumes are (in that location even when the template has left it, as
  long as the group still has the provider). Once the successor has been
  Ready a minute and the old node holds none of the group's Floating IPs,
  the old one is cordoned, drained through the Eviction API so
  PodDisruptionBudgets hold (a Job's pod gets an hour to finish), and its
  server and Node deleted. Controllers are marked the same way and
  replaced as below, keeping etcd's quorum. A node holding a local
  volume isn't rotated, and neither is one whose volumes the group can't
  reach any more (another provider): each is said on the events until
  its data moves, naming the `uz kube volume move NAMESPACE/CLAIM --to
  LOCATION` that moves it (#106); the autoscaler never does that itself. Nodes made by hand carry no template and rotate only
  when marked.
- **Moves single-pod services on purpose.** Forgejo, Stalwart, RustFS:
  one pod on a volume one node attaches at a time, so they can't run
  twice. Before a node is drained (rotated out or given back), each of
  them moves by itself: the node is cordoned with a Ready node of the
  group where the volume is, the pod is deleted, and the next one goes
  only once it's Ready again elsewhere; then the rest is drained. Such
  moves happen only in the group's `rotate_window` if it has one. When a
  node dies instead, the fencing moves them at once. Each move's gap
  (pod deleted, or node down, to Ready again) is a `PodMoved` event and
  `uz_autoscaler_pod_move_gap_seconds`.
- **Spreads the copies again.** When a node dies, its copies come back
  on the nodes left, and the host spread only counts when a pod is
  scheduled: they'd stay piled up after the replacement is Ready, one
  death away from losing every copy. So a Deployment or StatefulSet
  whose copies break their host spread, while another node could take
  one (Ready a minute, with room, its taints tolerated), has one copy
  evicted from the node with the most, PodDisruptionBudgets holding, and
  the scheduler puts it on the other. One copy at a time, only while
  every copy of it is Ready, never a pod with a volume. Each is a
  `Spread` event and `uz_autoscaler_spread_total` (#158).
- **Tidy.** A server with a group's labels that never became a node is
  deleted after 10 minutes.
- **No volumes left behind.** A Hetzner Volume or UpCloud storage outlives
  what it was made for: a cluster gone before its claims, a server deleted
  with a volume on it, a test that didn't clean up. Every 10 minutes the
  one holding the Lease lists each provider's volumes, and deletes one
  attached to no server that no PersistentVolume of the cluster names
  (handle, name or `pv-name` label), once it has seen it so for an hour in
  a row. A volume with Hetzner's delete protection or the label
  `uzcode-keep=true` stays, and so does one that isn't ready or is under
  an hour old. Each deletion is on its log with the volume's name, size,
  location, age and labels, and `uz_autoscaler_leftover_volumes` and
  `uz_autoscaler_volumes_deleted_total` count them (#18).
  `uz vm volumes` shows the same from your terminal, and `clean` doesn't
  wait the hour.
- **Says what it does.** Every decision is an Event on
  `uz-autoscaler/node-groups` (`kubectl -n uz-autoscaler get events`) and
  a Prometheus metric (`uz_autoscaler_*`).
- **Shows on uzcode.ai.** It keeps how each group is doing in
  `uz-autoscaler/node-groups-status`: every node (and server still coming
  up) with its state, provider, location, type, age and whether it's up
  to date, its places and what's bound to each, what the group costs per
  hour now and has cost this month (from the providers' prices), and its
  last 200 decisions. A controller
  that calls home hands it to uzcode.ai, whose Groups page shows it as it
  changes, with a button to rotate a group or one node.

- **Knows who left.** Next to that status it keeps a book of the cluster's
  addresses: whose each one is, and since when it's gone (for 400 days). A
  provider gives an address to someone else soon after, so `uz net forget`
  reads the book to clear out what your machine still has for the old server.

Two copies run on controllers in two locations; the one holding the
`uz-autoscaler` Lease acts. Its finalizer keeps a deleted Node until its
server is powered off and gone, so with no autoscaler running, a
`kubectl delete node` waits for it.

Tried on `core` with a throwaway group of three: deleting a server,
powering one off and `kubectl delete node` each brought a new node up in
its volume's location in about 90 seconds, and the pod on that volume
ran again 20 to 72 seconds after its node was declared dead.

## See it heal

```sh
uz kube group verify --dry-run  # what each check would kill, or why not yet
uz kube group verify            # kill nodes and check everything comes back
```

The end-to-end test (#98) kills nodes the ways they die: a worker's
server and a worker's Node, an ingress node while the edge answers on
the other, the bastion, the controller holding the API's Floating IP
(`kubectl` back within 30 s, the kubeconfig unchanged), a controller
(the API up throughout), two controllers (quorum recovered), and a whole
location powered off. Each check looks first and only runs when nothing
it kills would stay dead: a hand-made node, a missing Floating IP or a
role with both copies in one place blocks it, naming the issue it waits
on. While a location is off the test marks it down on the groups'
ConfigMap (`uzcode.ai/down: hetzner:nbg1`), and no new server goes there,
as in a real outage.

It also changes nodes on purpose and by load (#125), and puts each change
back afterwards:

```sh
uz kube group verify --only image,provider,scale
```

- `image` gives the workers' image the provider's other name for the
  same image, so every worker is out of date and gets rotated, one at a
  time. Then it changes the name back and waits for a second rotation.
- `provider` moves the `ci` group to the other provider and back.
- For both, every workload with two copies or more must keep one Ready
  the whole time, and each single-pod service must be back within
  2 minutes.
- `scale` queues 20 CI jobs and starts a workspace that won't share a
  node with any other workspace. New `ci` nodes must be Ready within
  5 minutes and the workspace running within 3. Once the load is gone,
  both groups must be back at `min` within 45 minutes.

## Ship it

```sh
uz kube group apply             # the groups and the providers' tokens
make -C lib/autoscaler push     # the image, into the cluster's registry
uz kube sync -t autoscaler      # RBAC, the DaemonSet and its Service
uz kube group adopt             # nodes made by hand join their groups
```

`make -C lib/autoscaler deploy` rolls a new build out.
