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
  can follow (a Hetzner Volume's location), falling back to the group's
  other places, or the next provider, only when nothing is stranded.
- **Follows the load.** Groups with `min` and `max` (workers, `ci`,
  `workspace`) grow when pods can't be scheduled: each pending pod is
  matched to the group whose new node would take it (zone, node
  selector, affinity, its requests against the server type, where its
  volumes are, its spread), and they're packed onto as few new nodes as
  hold them, up to `max`. A node already coming up counts, so nothing is
  made twice. When a group's nodes stay above 80% of their CPU or
  memory, by requests or by use (metrics-server), for 3 minutes, one
  more comes up where the group has the fewest.
- **Tidy.** A server with a group's labels that never became a node is
  deleted after 10 minutes.
- **Says what it does.** Every decision is an Event on
  `uz-autoscaler/node-groups` (`kubectl -n uz-autoscaler get events`) and
  a Prometheus metric (`uz_autoscaler_*`).

Two copies run on controllers in two locations; the one holding the
`uz-autoscaler` Lease acts. Its finalizer keeps a deleted Node until its
server is powered off and gone, so with no autoscaler running, a
`kubectl delete node` waits for it.

Tried on `core` with a throwaway group of three: deleting a server,
powering one off and `kubectl delete node` each brought a new node up in
its volume's location in about 90 seconds, and the pod on that volume
ran again 20 to 72 seconds after its node was declared dead.

## Ship it

```sh
uz kube group apply             # the groups and the providers' tokens
make -C lib/autoscaler push     # the image, into the cluster's registry
uz kube sync -t autoscaler      # RBAC, the Deployment, its PDB and Service
uz kube group adopt             # nodes made by hand join their groups
```

`make -C lib/autoscaler deploy` rolls a new build out.
