<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# ADR-0001: Network zoning and cluster topology

- **Status:** Proposed
- **Date:** 2026-11-28 (revised 2026-11-28: role-based VM names; `dmz` renamed `ingress`, `app` renamed `worker`; amended 2026-11-28: public mail and DNS through `ingress`, see [Amendment 1](#amendment-1-public-mail-and-dns-through-the-ingress-zone); amended 2026-12-18: `workspace` and `ci` zones, CI in the cluster, see [Amendment 2](#amendment-2-workspace-and-ci-zones-ci-in-the-cluster); amended 2026-12-22: the open questions settled, the firewall gap where TLS ends in the app, DNS stays ours, the `staff` zone, see [Amendment 3](#amendment-3-the-open-questions-settled); amended 2026-12-22: mTLS between services without a service mesh, see [Amendment 4](#amendment-4-mtls-between-services-without-a-service-mesh); amended 2026-12-30: the workspaces that drive reach the API, see [Amendment 5](#amendment-5-the-workspaces-that-drive-reach-the-api); amended 2026-12-30: the cluster owner, and who starts pods, see [Amendment 6](#amendment-6-the-cluster-owner-and-who-starts-pods); revised 2026-12-25: gVisor in force for the internet-facing and untrusted pods, and enforced by an admission policy, #238)
- **Deciders:** Platform team

## Context

We run a SaaS product on Kubernetes, operated by a handful of engineers who all work remotely from home networks with changing IP addresses (DDNS only). Staff use the product itself rather than separate internal tools.

The main question is what happens when a worker node is compromised. Root on a node exposes every pod scheduled there: mounted Secrets, service account tokens, mesh certificates, container memory, the kubelet's credentials and the node's cloud identity. How far an attacker gets from there depends on what credentials ever land on that node.

Real-world Kubernetes attacks mostly follow one chain: remote code execution in a pod, theft of the pod's service account token or cloud credentials, then escalation through over-privileged RBAC or IAM. Container escape to the node happens too, usually through misconfigured pods (privileged mode, hostPath, hostPID) rather than kernel zero-days. The design therefore has to (1) keep powerful credentials off exposed nodes, and (2) contain the damage if a node is lost anyway.

Constraints:

- Small team: every extra VM, cluster and tool adds maintenance load.
- Kubernetes is the default platform; VMs are allowed for corner cases.
- Self-managed control plane with three control-plane VMs.
- Audit logs can go to a managed bucket with object lock.

## Decision drivers

1. A compromised internet-facing node must not yield cluster or backend credentials.
2. Administrative access must survive a broken or compromised cluster.
3. Keep the VM count and operational load proportionate to a small team.
4. One toolset (GitOps) for as much as possible.
5. Evidence (audit logs) must survive a full compromise.

## Considered options

| Option | Summary | Outcome |
|---|---|---|
| A. Two clusters (DMZ cluster + protected cluster) | Separate control planes; strongest boundary | Rejected for now: ~29–35 VMs, two control planes to run |
| B. Single cluster, edge as standalone proxy VMs | Edge VMs hold no cluster credentials | Considered; strong boundary, but edge config lives outside GitOps |
| C. Single cluster, edge as a hardened node pool with a split gateway | Edge proxies run in the cluster but have no Kubernetes API access | **Chosen** |
| D. Bastion as a node pool | Same tooling for admin access | Rejected: admin access must not depend on the cluster it manages |

## Decision

We run **one Kubernetes cluster, `core`**, separated into zones by node pools, taints, admission policy, network policy, mesh authorization and per-pool cloud identities. The internet edge is a **hardened `ingress` node pool** behind a **managed WAF**. Administrative access runs on **one standalone VM (`bastion`)** outside the cluster. Identity, the database, egress and observability use **managed services**.

### Zones

| Zone | Cluster | Runs on | What runs there | Connects to | Connected from | Why we have it |
|---|---|---|---|---|---|---|
| `untrust` | — | — | The internet: customers, third-party APIs, other mail servers, DNS resolvers | `waf`, `identity` (login pages), `ingress` (mail and DNS ports only, Amendment 1) | `egress` (allowlisted destinations only) | The untrusted outside world. Everything about it is assumed hostile. |
| `corp` | — | Engineers' devices | Laptops running the WireGuard client and a DDNS updater | `mgmt` (WireGuard), `waf` (using the SaaS like customers), managed consoles and dashboards via SSO + MFA | Nothing | Engineers work remotely from changing home IPs. Access depends on device keys and SSO, not on location. |
| `mgmt` | None (standalone VM) | `bastion` | WireGuard gateway, bastion (SSH, `kubectl`, break-glass tools); config in Git, rebuilt from an image | `control-plane`, SSH to all `core` nodes, audit log bucket (session logs) | `corp`: WireGuard UDP only, from DDNS-allowlisted IPs | The independent way in. Must work when the cluster is broken or compromised. No stored credentials: short-lived SSO credentials per session. |
| `waf` | — | Managed WAF/CDN | WAF rules, DDoS protection, TLS at the edge | `ingress` (via the cloud load balancer) | `untrust` | Stops attacks and floods before they reach our infrastructure. The load balancer accepts traffic only from this service. |
| `ingress` | `core` | `ingress-1`, `ingress-2` (`ingress` node pool, tainted, protected label) | Envoy proxies managed by Envoy Gateway (Amendment 3), with no API access; gVisor; optionally Coraza; TCP and UDP proxies for mail and DNS (Amendment 1) | `worker` (named entry services, over mTLS; mail with the PROXY protocol, DNS as plain UDP/TCP), `control-plane` (kubelet only), `system` (xDS config only) | `waf` only, via the cloud load balancer; `untrust` on the mail and DNS ports only (Amendment 1) | Takes the traffic that passed the WAF, and the mail and DNS traffic that can't pass one. The proxies hold no Kubernetes permissions. |
| `control-plane` | `core` | `cp-1`, `cp-2`, `cp-3` | API server, etcd, scheduler, controller manager | Kubelets on all `core` nodes (via agent tunnels), `system` (admission webhooks) | `mgmt`, kubelets on all `core` nodes, `system` | Controls the whole cluster. Private, reachable only from `bastion` and the cluster's own nodes. |
| `system` | `core` | `cp-1`, `cp-2`, `cp-3` (alongside `control-plane`) | GitOps agent, cert-manager, external-secrets, policy engine, mesh control plane, gateway controller, CoreDNS | `control-plane`, `egress` (Git, registry, secret store) | `control-plane` (webhooks), `worker` sidecars and `ingress` proxies (xDS config port only) | Holds the most powerful service accounts, so it shares nodes only with the control plane. |
| `worker` | `core` | `worker-1`, `worker-2`, `worker-3` | The SaaS; the mail server (Stalwart) and the DNS server behind `ingress` (Amendment 1) | `worker` (mesh-authorized), `data`, `identity` (token validation), `egress` | `ingress`, `worker` | The product. Sees customer data, never raw internet traffic. |
| `workspace` (Amendment 2) | `core` | `workspace-1` (`workspace` node pool, tainted, protected label) | Dev containers (`uz ws`): a root shell with sudo for each user, on gVisor (#234) | DNS (CoreDNS), `untrust`, the edge's public ports; `control-plane` on 6443 from those that drive (Amendment 5); the internal sites (Amendment 6, ADR-0006) | Nothing over the pod network; its user through `kubectl exec`, which goes through `control-plane` | The cluster owner's people and agents (Amendment 6) run whatever they like there. It must never become a way onto a node or into the product. |
| `ci` (Amendment 2) | `core` | `ci-1` (`ci` node pool, tainted, protected label) | One throwaway Forgejo Actions runner pod per job, on gVisor (#235) | DNS (CoreDNS), `untrust`, the edge's public ports | Nothing | Jobs run whatever a push or pull request brings, so they get the same treatment as `workspace`. |
| `staff` (Amendment 3) | `core` | `worker-1`, `worker-2`, `worker-3` (separate route or hostname) | Staff-only functions (cross-tenant support, impersonation, billing overrides) | `worker`, `data` | `mgmt` only, never `ingress` | Staff powers require the VPN plus phishing-resistant MFA; every action is logged to the audit log bucket. |
| `identity` | — | Managed IdP | Customer and engineer login, token issuing | Nothing | `untrust` (login pages), `worker`, `corp` (admin console) | Whoever controls it can issue valid tokens. Managed gives MFA, passkeys and patching for free. |
| `data` | — | Managed database | The SaaS database | Nothing | `worker`, via a private endpoint only | Holds what everything else protects. Never publicly reachable. |
| `egress` | — | Cloud NAT | Fixed outbound IPs | `untrust` (allowlisted destinations only) | `worker`, `system`, observability agents | One controlled path out, with fixed IPs third parties can allowlist. |
| `observability` | Agents on `core` nodes; the rest managed | Managed service + agents on every VM + audit log bucket | Logs, metrics, traces, dashboards; audit logs in a bucket with object lock (compliance mode) | Nothing | Agents on every VM (push via `egress`), `corp` (dashboards via SSO), `control-plane` and `bastion` (audit logs) | Visibility, plus evidence that survives a full compromise. |

Implicit flows, allowed explicitly but only on their specific ports:

- Kubelets on all `core` nodes → API server on 6443.
- `worker` sidecars and `ingress` proxies → `system` mesh config port. With no mesh (Amendment 4) only the `ingress` proxies' xDS port is left.
- Every VM → managed observability (logs, metrics) and the audit log bucket.
- `workspace` and `ci` nodes → the API server on 6443 and the other nodes' flannel ports, and nothing else; their pods reach no node at all (Amendment 2), but for the workspaces that drive, which reach the API server (Amendment 5).

Everything not listed is denied.

### VM inventory

| VM | Zone | Cluster | Role |
|---|---|---|---|
| `bastion` | `mgmt` | None (standalone) | WireGuard gateway + bastion |
| `ingress-1`, `ingress-2` | `ingress` | `core` | Envoy proxies, no API access |
| `cp-1`, `cp-2`, `cp-3` | `control-plane` + `system` | `core` | API server, etcd, plus the `system` pods |
| `worker-1`, `worker-2`, `worker-3` | `worker` | `core` | The SaaS |
| `workspace-1` | `workspace` | `core` | Workspaces (Amendment 2) |
| `ci-1` | `ci` | `core` | CI jobs (Amendment 2) |

Total: **11 VMs**. VMs are named after their role. If `system` later moves to its own nodes, they become `sys-1`, `sys-2` (13 VMs).

### Key rules

**Access (`bastion`)**

- Only WireGuard's UDP port is exposed, and only to DDNS-resolved engineer IPs. The firewall re-resolves DDNS names every 1–2 minutes; DNS TTLs are short. DDNS updaters run on the engineers' devices, not home routers.
- SSH listens on the WireGuard interface only.
- One WireGuard peer per device; revoking a device means removing one peer.
- No long-lived credentials on the box: `kubectl` via OIDC, SSH certificates valid for hours.
- Outbound limited to the API server, the SSO provider, the audit log bucket and package mirrors.
- Session and command logs stream to the audit log bucket.
- A documented break-glass path (cloud console with MFA) exists in case `bastion` is lost.

**Edge (`ingress`)**

- Control plane and data plane are split: the gateway controller runs in `system`; the Envoy proxies on `ingress-1` and `ingress-2` receive config over xDS and have no Kubernetes API permissions and no service account tokens.
- Nodes carry the label `node-restriction.kubernetes.io/zone=ingress` (which a kubelet cannot set on itself), a taint, and required node affinity. An admission policy rejects any other pod that tries to tolerate the taint.
- No pod on the ingress nodes runs privileged, shares a host namespace, mounts a host path, adds a capability or holds a token the API server takes; their logs and metrics come from the host's daemon (#25, #26). `uz kube sync` fails, naming the pod, on any that does (`edge_pods/check`, #27), so a later role that is let onto the edge can't bring one back unnoticed. Only k3s's ServiceLB pods add a capability there (`NET_ADMIN`, in their own network namespace, to forward the node's ports to the Envoys' Service).
- ingress-nginx is not used (retired upstream in March 2026).
- The cloud load balancer accepts traffic from the WAF provider's ranges only on 80 and 443. The mail and DNS ports (25, 465, 587, 993, 995; 53 UDP and TCP) are open to anyone and go to the same Envoy proxies (Amendment 1).

**Nodes**

- API server runs with `--authorization-mode=Node,RBAC` and the NodeRestriction admission plugin.
- No extra RBAC grants to `system:nodes`.
- Nodes join with short-lived bootstrap tokens; certificates rotate.
- Kubelet: anonymous auth off, webhook authorization, read-only port closed, `seccompDefault: true`, `protectKernelDefaults: true`.
- Nodes only reach the API server on 6443; the control plane reaches kubelets through agent tunnels; etcd ports 2379–2380 are open only between `cp-1`–`cp-3`.
- Control-plane VMs are tainted so only `system` pods run there.
- Secrets are encrypted at rest; etcd is backed up to a separate bucket.
- Instance metadata is blocked from pods (IMDSv2, hop limit 1); each node pool has its own minimal cloud role.

**Workloads**

- Restricted Pod Security Standards in all application namespaces. `workspace` and `ci` enforce `baseline` with user namespaces instead (Amendment 2).
- `automountServiceAccountToken: false` unless needed; RBAC namespaced and minimal, especially for DaemonSets, CI/CD and GitOps.
- Default-deny NetworkPolicies; mTLS with per-service authorization, by a gate in each service's pods rather than a service mesh (Amendment 4).
- gVisor for pods that handle untrusted input, and an admission policy that keeps them there: in a namespace that faces the internet or runs untrusted code, a pod not on gVisor is refused (#238, see "In uzcode").
- Runtime detection (Falco or Tetragon) on all nodes. Falco it is, on each node's host (#31, see below).

**Audit logs**

- Object lock in compliance mode; writers have write-only credentials; the bucket sits outside the clusters' cloud permissions (ideally a separate account).

### Implementation notes for k3s

If the cluster runs on k3s, these defaults must change:

- Never give the server token to workers; use `k3s token create --ttl 1h` bootstrap tokens per join.
- Configure a Pod Security admission config enforcing `restricted`.
- Write NetworkPolicies (k3s enforces them but ships none).
- Enable audit logging (off by default).
- Set `secrets-encryption: true` and `protect-kernel-defaults: true`.
- `--disable=traefik,servicelb`; use Envoy Gateway instead.
- `--node-taint` on servers so only `system` pods run there.
- `--flannel-backend=wireguard-native` (or Cilium) for encrypted node traffic.
- Embedded etcd across `cp-1`–`cp-3`.
- Verify with kube-bench (k3s profile). Every node does, every 6 hours (#32, see below).

## Consequences

### Positive

- A compromised `ingress` node yields no Kubernetes API permissions and no backend credentials beyond its own TLS certificates.
- Admin access is independent of the cluster and keeps working when the cluster does not.
- Audit evidence survives even a full compromise.
- Nine VMs and one cluster are manageable for a handful of engineers; nearly everything is deployed via GitOps.
- Managed identity, database, WAF and observability remove large operational burdens.

### Negative

- One shared control plane: an API server vulnerability, a leaked cluster-admin credential or a malicious admission webhook affects all zones at once.
- `ingress` nodes are cluster members with kubelet credentials and a network path to the API server. A standalone proxy VM would be a harder boundary.
- `system` pods share nodes with etcd.
- Isolation depends on many settings staying correct (taints, admission policies, NetworkPolicies, RBAC, firewall rules). Drift opens paths silently.
- Dependency on several managed providers (WAF, IdP, observability, database).
- Mail and DNS reach `ingress` without a WAF in front (Amendment 1); rate limits and the servers' own protections stand in for it.

### Risks and mitigations

| Risk | Mitigation |
|---|---|
| Ingress proxy exploit on `ingress` | Managed WAF in front, gVisor (in force, and enforced by `uzcode-sandbox` since #238), no API access, node-level isolation |
| Container escape on a `worker` node | Restricted PSS, gVisor where exposed (Forgejo and the registry since #236, the console, its API and IAM since #237, RustFS and clusterlean.com since #240, and the sites no role deploys, evgnomon.org, archive.uzcode.ai's proxy and idiomatic.rs, since #244), enforced by `uzcode-sandbox` (#238), minimal tokens, runtime detection |
| Stolen service account token | No automount, minimal RBAC, bound short-lived tokens, audit alerts |
| VPN zero-day on `bastion` | WireGuard's small attack surface, DDNS allowlist, no stored credentials on `bastion` |
| DDNS account takeover | VPN still requires device keys and SSO; DDNS is only an outer layer |
| Configuration drift | Everything in Git, admission policies (`uzcode-zones`; `uzcode-sandbox` refuses a pod off gVisor in a namespace that requires it, so a role change, a new chart or a hand-made pod can't quietly land on runc, #238), periodic kube-bench runs |
| Floods or exploits on the mail and DNS ports, which skip the WAF | Per-address connection and rate limits in the ingress nodes' nftables, which see every client's address, DNS resolvers' too (#29), Envoy's connection limits per Gateway, Stalwart's per-address limits and blocking (it sees the client's address through the PROXY protocol), gVisor for Stalwart and the DNS server (#154) |
| No firewall can look inside traffic whose TLS ends in the app: mail on every port and Forgejo SSH (the registry's TLS ends at the Envoys since #196, so the WAF reads its requests). `ingress` sees only addresses, ports and the SNI (Amendment 3) | L3/L4 at `ingress`: per-address limits (#29) and a blocklist in the ingress nodes' nftables, fed by Spamhaus DROP (#183) and by the addresses Stalwart bans (#184), so a known-bad client is dropped at the edge, not at the app; past that, the apps' own limits and bans, and gVisor (#154) |
| Gateway API's experimental `TCPRoute` and `UDPRoute` change or go away | Pin the Gateway API and Envoy Gateway versions; mail and DNS are a handful of routes to move |
| Kernel escape from a workspace or a CI job (Amendment 2) | Workspaces (#234) and CI jobs (#235) on gVisor, enforced by `uzcode-sandbox` (#238), so a kernel bug alone doesn't reach the node; Pod Security `baseline`, nodes of their own that reach only the API and flannel, their pods kept off every node by the host firewall |

## Open questions

None left. Each one and where it was settled:

- ~~Does the SaaS have staff-only powers?~~ Yes (`iam.manage`, `catalog.sync`), so the `staff` zone is built (Amendment 3, #185).
- ~~Where does CI/CD run?~~ Settled in Amendment 2: in `core`, in a `ci` zone of its own, one throwaway pod per job.
- ~~Which gateway: Envoy Gateway or an Istio ingress gateway?~~ Envoy Gateway (Amendment 3).
- ~~Kubernetes distribution: k3s, Talos or another distribution?~~ k3s (Amendment 3).
- ~~Mail's implicit-TLS ports (465, 993, 995): terminate TLS at Envoy, or pass it through?~~ Passed through: TLS ends at Stalwart on every mail port, and no mail key sits on `ingress` (Amendment 3, with the firewall gap that comes with it).
- ~~DNS through a UDP proxy: are per-client limits at Envoy enough, or should DNS move to a managed provider?~~ DNS stays ours; the per-client limits go in the ingress nodes' firewall, which still sees the client's address (Amendment 3).

## Revisit when

- Anyone outside the platform team needs admin or internal access: split `access` from `mgmt` onto its own VM.
- An outsider (Amendment 6) has to run something: that gets a cluster of its own, never a zone in this one. The untrusted code of the cluster owner's own people already runs in the `workspace` and `ci` zones (Amendment 2).
- Compliance scope (e.g. PCI) requires a hard segmentation boundary: move `ingress` to standalone VMs or a separate cluster, and consider a separate cluster for `data`.
- Partners need more access than ordinary users: add a `partner-edge` zone.
- A flood on port 53 fills the ingress nodes' uplink, or DNS has to answer
  when the cluster doesn't: add a managed secondary (or move DNS to one,
  Cloudflare say), with the zones still kept in the user config and
  delivered from there (Amendment 3).
- A flood on the mail ports gets past per-address limits and blocklists
  (many addresses, each under the limit): put a scrubbing service in front
  of the ingress nodes.

## Amendment 1: public mail and DNS through the ingress zone

- **Date:** 2026-11-28
- **Status:** Proposed

### Context

The decision above only considers HTTP to the SaaS. We also run a mail
server (Stalwart) and an authoritative DNS server, whose ports have to be
reachable from the whole internet: other mail servers deliver to port 25
directly, and resolvers query port 53 directly. An HTTP WAF can carry
neither. Publishing them straight from the nodes (a k3s ServiceLB
`LoadBalancer`) would hand raw internet connections to pods in `worker`,
and `externalTrafficPolicy: Local`, used to keep the sender's address, would
pull Stalwart, its mail and its credentials onto the `ingress` nodes. Both
break the zones above.

### Decision

**Through Envoy in the ingress zone.** Envoy proxies the TCP ports (25, 465,
587, 993, and 995 for POP3) and DNS's UDP and TCP 53, and passes the client's address on to
Stalwart with the PROXY protocol. Workers then only ever get connections
from the ingress proxies, the same as HTTP today.

- These ports skip the WAF and are open to anyone. In their place come rate
  limits and the protections built into Stalwart and DNS.
- TLS on SMTP's STARTTLS ports has to end at Stalwart, because it starts
  inside the protocol, so ingress can't look inside that traffic.
- Envoy routes TCP and UDP through Gateway API's experimental `TCPRoute` and
  `UDPRoute`.
- Stalwart and the DNS server run in `worker` and accept connections from
  the ingress proxies only (NetworkPolicy), like the SaaS's entry services.

### Consequences

- `worker` still never takes a connection from the internet, and a
  compromised `ingress` node still holds no mail data or mail credentials.
- Stalwart and the DNS server parse untrusted protocol data from the
  internet, so they count as pods that handle untrusted input (gVisor).
- The mail and DNS ports have no WAF or DDoS service in front of them; a
  flood on them reaches the `ingress` nodes.
- We depend on Gateway API's experimental channel for `TCPRoute` and
  `UDPRoute`, and have to install its CRDs ourselves.
- DNS clients' addresses are not passed on to the DNS server (settled in
  Amendment 3: the limits that need them go in the ingress nodes'
  firewall).

## Amendment 2: workspace and ci zones, CI in the cluster

- **Date:** 2026-12-18
- **Status:** Proposed

### Context

The decision above assumes nothing in `core` runs code we haven't
reviewed, and leaves CI open (hosted runners, or self-hosted ones on
ephemeral VMs outside `core`). Two things now do run such code:

- **Workspaces** (`uz ws`): a dev container for each user on the cluster,
  a root shell with sudo by design. Users install and run whatever they
  like there.
- **CI jobs**: Forgejo Actions for the repositories on our own forge, which
  run whatever a push or a pull request brings.

Before this amendment a workspace was a pod in the `workspace` namespace
with nothing around it: a mounted service account token, no NetworkPolicy,
and any node to run on, next to the product. Every node's host firewall
took whatever a pod sent, so a pod reached its node's SSH, kubelet,
node-exporter and NodePorts, and the API through the `kubernetes` Service.
One hop from a workspace or a job to a node is the escalation this ADR is
built against: a node holds the kubelet's credentials, the secrets of
every pod on it and its cloud identity.

### Decision

**Two more zones in `core`, `workspace` and `ci`,** built like `ingress`,
with the untrusted code on nodes of their own and kept off every node's own
ports.

*Nodes.* Each zone has its own node pool (`workspace-1`, `ci-1` to start).
The nodes carry the protected label
`node-restriction.kubernetes.io/zone=<zone>` and register with the taint
`uzcode.ai/zone=<zone>:NoExecute`. One `ValidatingAdmissionPolicy` covers
every zone: a pod may tolerate a zone's taint only in a namespace labelled
`uzcode.ai/zone=<zone>`, and only by value, and no pod outside
`kube-system` may tolerate every `NoExecute` taint. So workspaces and jobs
never share a node with the product, the system pods or etcd, and nothing
else lands on theirs.

*Pods.* Workspace and job pods mount no service account token, run in a
user namespace of their own (`hostUsers: false`), so root in them is an
unprivileged uid on the node, and their namespaces enforce Pod Security
`baseline`: no host namespaces, hostPath, hostPort or privileged mode.
`baseline`, not `restricted`, because root and sudo inside are the point
of a workspace and of most CI images. The user namespace is what stands in
for `restricted` there.

*Network.* A default-deny NetworkPolicy in each namespace, both ways.
Nothing comes in over the pod network (a user reaches a workspace with
`kubectl port-forward`, which goes through the API server; `kubectl exec`
since #239). Going out:
DNS to CoreDNS, the internet except every private range, the pod and
Service ranges, the link-local range and every node's address, and the
edge's public ports (80, 443, Forgejo SSH). So a workspace or a job reaches
our forge, the console and the registry through the edge like anyone on
the internet, and nothing of the cluster. They go out through their nodes'
own addresses, not `egress`: they need the whole internet (packages, git),
which an allowlist can't hold, and their traffic shouldn't come from the
fixed addresses third parties allowlist for the product.

*Host firewall.* NetworkPolicy doesn't reliably cover a pod talking to its
own node, so every node's host firewall drops new connections from these
zones' pod ranges to its own addresses (NodePorts included), and drops
what they send on to another node or to the metadata address. The other
nodes take `workspace` and `ci` nodes on the API (controllers) and
flannel only, not on the kubelet or node-exporter.

**CI runs in the cluster, in `ci`, one throwaway pod per job.** A
controller in `ci-system`, on the `worker` nodes, asks Forgejo for waiting
jobs, registers an ephemeral runner for each (Forgejo deletes it once its
one job is done), and starts a pod in `ci` that runs exactly that job. It
removes the pod and its runner token afterwards, and kills a pod that runs
past its pool's timeout. Only the controller holds the Forgejo token, and
its service account can only make and delete pods and secrets in `ci`.

- A runner holds no kubeconfig. A job pushes to Git and publishes releases
  on the forge; deploys stay `uz kube sync` from a mesh member, through
  `bastion`.
- A job gets no registry login. Short-lived per-repository push tokens
  were weighed and dropped: only a few repositories run jobs, and their
  owners can push already, so the scoping would mostly guard us against
  ourselves. The real gap is that the registry is on the public edge; an
  internal edge that takes it off the internet is the fix (#64). Image
  builds in jobs come with it (#63).

Why not the open question's preferences:

- **Hosted runners** would need a token for our forge and our registry
  held outside, and pay for minutes; the forge is ours, so its CI can be
  too.
- **Ephemeral VMs per job** give a harder boundary than a pod, but need a
  cloud API token in the controller and a minute or more of boot per job,
  and are a second way to run things beside Kubernetes. A pod per job on
  nodes of their own, with the host firewall, user namespaces and no
  token, keeps one toolset (driver 4) and no extra standing VMs beyond
  one small node (driver 3).

### Consequences

- A workspace or a job that gets root in its container is an unprivileged
  uid on its node, with no token, no host access, and no path to any
  node's ports, the metadata address or another namespace.
- ~~What stands between them and the node is the kernel they share with it.
  A kernel escape lands on a `workspace` or `ci` node, whose kubelet can
  only read the pods there (the Node authorizer) and which reaches only the
  API and flannel. That is the boundary until gVisor or a VM sandbox comes
  (#30).~~ Workspaces (#234) and CI jobs (#235) no longer share it, below.

*Revised 2026-12-25 (#234): workspaces on gVisor.* A workspace's pod runs
on the `gvisor-workspace` RuntimeClass once every node it may run on has
it: gVisor's kernel and network stack, so what a user runs talks to
gVisor's Sentry, not the node's kernel, and a kernel bug is no longer
enough to reach the node. It would take a bug in gVisor, then one in the
few calls the Sentry makes to the node's kernel under its seccomp filter.
The zone's own nodes, the host firewall, Pod Security `baseline`, no token
and the NetworkPolicy stay as they are around it.

- The runtime is the Envoys' gVisor (#30) with `allow-suid`, so setuid
  binaries like `sudo` work; gVisor ignores the bit by default. Raising
  ids changes only the credentials gVisor's kernel keeps. Each node's
  `uzcoded` labels it `uzcode.ai/gvisor-workspace=true` once its
  containerd has the runtime; until every workspace node has it the pods
  stay on runc, and `uz ws up` and the console's daemon say which nodes
  hold them back.
- On gVisor the pod runs without its own user namespace (`hostUsers`
  stays true): runsc can't join the one containerd makes for a pod
  (google/gvisor#13303, the sandbox never starts), and no gVisor release
  fixes it yet. Root in there is root of gVisor's kernel, not the node's.
  On runc the pods keep `hostUsers: false`. `uz ws check` takes
  `hostUsers: true` on the gVisor classes only.
- The runtime has directfs off (#242). With it on, gVisor's Sentry opens
  the pod's files itself and runs as host uid 0 with CHOWN, DAC_OVERRIDE,
  DAC_READ_SEARCH, FOWNER, FSETID and SYS_PTRACE (seen on a node), so a
  Sentry exploit would hold those. With it off the gofer opens the files
  and the Sentry runs as nobody (65534), with no capabilities, in a user
  namespace that maps only that uid. The `gvisor` runtime, used by CI jobs
  and the netstack edge pods, has it off too, and so has `gvisor-hostnet`
  (#247). Cost on core's workspace node: a cold release build of ripgrep
  takes 65-68 s against 58-60 s with directfs on, and work that is all file
  metadata (copying, listing and deleting the cargo registry, `stat` on
  every file of a tree) about three times as long.
- On `gvisor-hostnet` (RustFS, Forgejo, Stalwart, PowerDNS) runsc keeps the
  Sentry in the pod's user namespace for the host's network, whatever
  directfs is, so with `hostUsers: true` it stays host uid 0. Directfs off
  still takes its file capabilities (CapEff `0x8141f` became `0x81400`:
  NET_BIND_SERVICE, NET_ADMIN, SYS_PTRACE), its descriptors of the host's
  directories and every call that opens a file from its seccomp filter.
  Measured on core's workers (2 vCPU, busy), on against off: Stalwart
  (sending, delivery, IMAP LIST, CREATE and FETCH) and PowerDNS's queries
  the same within the noise, `pdnsutil` writes about 20% slower; Forgejo's
  https clone the same, a push of uzcode into an empty repo 41-43 s against
  44-50 s, the API's commit list about 25% slower, the repo page through
  the edge 1.7 s against 2.0 s; RustFS 4 KiB PUTs 19-24 against 12 a
  second, 4 KiB GETs 30% fewer, 16 MiB PUTs 10-17 against 9-10 MiB/s,
  16 MiB GETs the same (about 140 MiB/s). Mail and DNS, which take
  connections straight from the internet, pay nothing; RustFS's small
  writes pay the most, and its load is mostly large objects. Only
  `hostUsers: false` (google/gvisor#13303) takes the Sentry off host uid 0.
- Users reach a workspace through `kubectl exec` into its sshd (`sshd -i`,
  `uz ws proxy`, #239), not `kubectl port-forward`, which can't reach into
  a pod on gVisor's own network stack; `uz forward ws` relays each
  connection over `kubectl exec` too. So the netstack runtime works, and
  nothing in the pod gets the host kernel's sockets.
- Checked on core: `uz ws up`, ssh, scp, rsync, `sudo apt install`,
  `git clone`, inotify (on `/tmp` and the home volume), installing Rust
  with rustup and `cargo build --release` of ripgrep, `uz forward ws`, and
  a workspace's processes outliving the ssh session. The NetworkPolicy
  holds from inside gVisor (nodes, the metadata address and the API closed,
  the internet open). Nothing a workspace needs broke. A cold release build
  of ripgrep on the home volume takes 86 s on 2 vCPUs against 66 s on runc,
  about a third more; a new `uz forward ws` connection takes about 0.7 s,
  one exec, and is as quick as any once open.

*Revised 2026-12-25 (#235): CI jobs on gVisor.* gVisor is part of the
`ci` zone's boundary too. A job pod runs on the `gvisor` RuntimeClass, the
Envoys' netstack runtime, once every `ci` node carries
`uzcode.ai/gvisor=true`: what a push brings talks to gVisor's Sentry, not
the node's kernel. The zone's nodes, the host firewall, Pod Security
`baseline`, no token and `ci-jobs` stay around it as they were.

- Nothing reaches a job pod over the network, not even a port-forward, so
  it needs neither the host's sockets (`gvisor-hostnet`) nor setuid
  (`gvisor-workspace`): a job runs as root already.
- As with the workspaces, the pod has `hostUsers: true` on gVisor (runsc
  can't join the pod's user namespace, google/gvisor#13303; checked on the
  ci node: the sandbox never starts). Root in a job is root of gVisor's
  kernel. On runc the pods keep `hostUsers: false`.
- `uz ci enable` tells the controller which kernel the jobs get, and
  `uz kube sync` keeps it up to date with the nodes; while a `ci` node has
  no gVisor the jobs stay on runc and the controller's log names it.
- Checked on core: the runner binary copied in from the controller's image
  runs, and uzcode's own pipelines pass in it: `Make` and `Build`
  (checkout, `make build` with sccache on RustFS through the edge, `make
  test`, `make dist`), so git, crates.io, the forge and the edge all work
  from gVisor's network stack. The NetworkPolicy holds from inside it
  (every node's kubelet and SSH, the metadata address and the API closed;
  the forge and the internet open). Nothing broke. The price is time: the
  same commit's `Build` took 31 min on gVisor against 19 min on runc
  (1860 s against 1157 s), `Make` 10 s against 5 s.
- Image builds in a job (#63) meet gVisor's kernel: a job may make user
  and PID namespaces and mount a tmpfs in one, but not overlayfs (not as
  root of the pod, and not in a user namespace). A remote BuildKit, as #63
  plans, isn't touched by it.
- Two more nodes, two more namespaces and one more controller to keep.
- The isolation is more settings that can drift (labels, taints, the
  admission policy, two NetworkPolicies, the host firewall's pod ranges).
  A probe proves it on every `uz kube sync -C`: from a pod in each zone,
  every node's own ports, NodePorts, the metadata address and every
  Service but DNS and the edge are closed, and the internet and the edge
  are open; and no pod there has a token, host access, or no policy.
- CI jobs can't build or push container images until #63 and #64.

*Revised 2026-12-25 (#238): gVisor enforced.* The `workspace` and `ci`
namespaces are labelled `uzcode.ai/sandbox=required` while their pods run
on gVisor, so the admission policy `uzcode-sandbox` refuses a pod there
on runc (see "In uzcode"). A workspace stopped from before its nodes had
gVisor starts again on `gvisor-workspace` (`uz ws start` and the console
move it over first); one still running on runc keeps running, and a pod
that replaces it would be refused, so `uz ws up` brings it back on gVisor.
The `isolation/zones` probe runs on the zone's class, as its workloads do.

- Deploys from CI aren't possible by design: a job's push lands in Git,
  and a person runs `uz kube sync`.

## Amendment 3: the open questions settled

- **Date:** 2026-12-22
- **Status:** Proposed

### Context

The decision left six questions open. CI was settled in Amendment 2. Of
the rest, three were settled by what we built (#3, #4): the gateway, the
distribution, and TLS on the mail ports. The other two needed a decision:
how DNS gets per-client limits when the DNS server only sees Envoy, and
whether the SaaS has staff-only powers.

Passing TLS through has a price the decision didn't name. When TLS ends
in the app, `ingress` only sees addresses, ports and the SNI, so nothing in
front of the app can look at the traffic. That holds for mail on every
port, the registry (a `TLSRoute` that passes TLS through) and Forgejo's
SSH port. Ending TLS at Envoy instead wouldn't fix it on its own: Envoy has
no SMTP or IMAP filter, and STARTTLS on 25 and 587 starts inside the
protocol, so it can't end at Envoy anyway.

### Decision

- **Gateway: Envoy Gateway.** Its controller runs in `system` and the
  Envoys on `ingress` get their config over xDS with no API permissions,
  which is what the zones need. Istio would bring a mesh we don't run yet.
- **Distribution: k3s**, with the defaults of "Implementation notes for
  k3s" built into `uz kube enable` (see "In uzcode").
- **Mail TLS passes through.** TLS ends at Stalwart on every mail port, so
  no mail key sits on `ingress`, the same as STARTTLS has to anyway.
- **The firewall gap is covered at L3/L4, not accepted as it is.** What
  `ingress` can still do, it does, in the ingress nodes' nftables, where
  every client's real address is seen before Envoy:
  - per-address connection and rate limits on every public port, and
    Envoy's connection limits per Gateway (#29);
  - a blocklist set that drops known-bad addresses before they reach
    Envoy: Spamhaus DROP (#183), and the addresses Stalwart bans for auth
    failures and abuse, so a banned client is dropped at the edge, not
    after it has reached `worker` (#184). A module of the daemon keeps the
    set; the ingress nodes get a list of addresses only, never a Stalwart
    credential.

  CrowdSec is left out for now: another agent on the edge and a shared
  feed, for what Spamhaus and Stalwart's own bans already give us.
- **DNS stays ours, behind Envoy.** The DNS server only sees the Envoys'
  addresses, but the ingress nodes' firewall sees the resolvers', so the
  per-client limits go there (#29), which also caps how much a spoofed
  source can get reflected at someone. A managed provider would be one
  more outside party holding the zones; it's a "Revisit when".
- **The SaaS has staff-only powers, so the `staff` zone is built.** Staff
  hold `iam.manage` (IAM's management API: granting roles and groups,
  which also hands out membership without paying) and `catalog.sync`
  (writing the server catalog every user shares) (ADR-0003). Today both
  go through the public edge, behind a permission and nothing else. Their
  routes come off the public Gateway and are served only to the mesh
  (through `bastion`), with a passkey behind the token and every call in
  the audit log (#185, #152). `uz-iam iam` through `kubectl exec` stays
  the break-glass way.

### Consequences

- Mail, the registry and Forgejo SSH have no firewall that reads their
  traffic (the registry's TLS ends at the Envoys since #196, Amendment 4,
  so the WAF reads its URIs and headers now). Abuse that stays under the per-address limits, from addresses
  on no list, reaches the app, and only the app's own limits and bans stop
  it.
- A ban decided by Stalwart takes effect at the edge on the next round
  of the feed, not at once.
- The blocklist can lock out a legitimate sender listed by mistake;
  our own addresses are never blocked, whatever a list says.
- The DNS server can't tell clients apart, so anything per client lives
  at the edge, not in PowerDNS.
- Staff can't grant roles or sync the catalog from anywhere but the mesh.

## Amendment 4: mTLS between services without a service mesh

- **Date:** 2026-12-22
- **Status:** Proposed

### Context

The decision asks for "mesh mTLS with per-service authorization" between
`ingress` and `worker` and between `worker` services, and names a mesh
control plane in `system`. Traffic between nodes is already encrypted
(flannel over WireGuard), and default-deny NetworkPolicies (#24) say which
addresses may connect. But a backend still can't tell the Envoys from any
other pod that gets their address, and the policies can't say who is
calling, only from where (#10).

The meshes we looked at each put something on every node the edge can't
take:

- **Linkerd** needs `NET_ADMIN` and `NET_RAW` in every meshed pod (its
  proxy-init), which Pod Security `restricted` refuses, or its CNI plugin, a
  DaemonSet with host paths on every node. Its stable releases are no
  longer open source, only weekly edge ones.
- **Istio's ambient mode** runs ztunnel, a privileged DaemonSet, and
  istio-cni on every node.
- **Cilium** would replace flannel, with a privileged agent on every node,
  and its mutual authentication needs SPIRE.

Every one of those is a privileged or host-path pod on the ingress nodes,
which the edge rules forbid and `edge_pods/check` (#27) fails on.

### Decision

**No service mesh. Envoy Gateway's `BackendTLSPolicy` for the edge hop,
and a gate in each backend's pods.**

- **One CA.** cert-manager's ClusterIssuer `uzcode-mesh`, its key in
  `cert-manager` on the controllers, where every Secret can be read
  anyway. A service's identity is a SPIFFE URI in its certificate,
  `spiffe://cluster.local/ns/<namespace>/svc/<name>`, good for a week and
  renewed with a new key.
- **The edge hop.** The Envoys present their own certificate
  (`ns/envoy-gateway-system/svc/envoy`) to the backends, set on the
  EnvoyProxy (`backendTLS.clientCertificateRef`). The controller hands it
  to them over xDS, so nothing new is mounted on the ingress nodes and no
  pod there changes. A `BackendTLSPolicy` on each gated Service has them
  check the backend back: the CA, the Service's name and its identity.
- **The gate.** An Envoy beside the app in its pod (a native sidecar):
  no capability, no token, no iptables, since the Service points at the
  gate's port (15443) instead of the app's. It takes TLS 1.3 only, with a
  client certificate from the CA whose identity is on the gate's list of
  callers, and passes the bytes on to the app on 127.0.0.1. No
  certificate, or one for another service, fails the handshake. It picks
  up a renewed certificate on its own: every 30 seconds it reads the files
  again, since on gVisor it doesn't hear of the kubelet's change (#276).
- **Address and identity together.** The namespace's NetworkPolicy lets
  the Envoys in on the gate's port only, so a backend takes the edge only
  from the Envoys' pods *and* only with their certificate.
- **Between `worker` services** the callee's gate lists the caller's
  identity, and the caller gets a gate of its own on 127.0.0.1 that opens
  the mTLS connection with its certificate, and goes on only when the
  callee's certificate names the callee (#191). The app only changes
  where it connects: its own loopback. The callee's NetworkPolicy lets
  the caller in on the gate's port only. clusterlean's contact form
  reaches Stalwart's submission (465) this way, its own TLS to Stalwart
  inside, and VictoriaMetrics' dashboards sidecar reaches RustFS's S3 API.
  The namespaces in `rustfs_clients` run pods uz doesn't make, so they
  still reach RustFS by address, on its plain ports.
- **The edge's TCP routes** (#193) take the same certificate: Envoy
  Gateway applies a `BackendTLSPolicy` and the EnvoyProxy's client
  certificate to a `TCPRoute`'s backend as to an `HTTPRoute`'s (1.10, the
  one we run). Each mail port (25, 465, 587, 993, 995) goes to a door of
  Stalwart's gate, and git over SSH to a door of Forgejo's. A gate can have
  several doors, each a port of its own with its callers and its app port,
  rather than names in the SNI: the Envoys send every port of a Service
  the same SNI (the policy's hostname), and a PROXY protocol header comes
  before any SNI. The Envoys write that header before their TLS; a mail
  door takes it once the handshake has let them in and opens Stalwart's
  connection with one naming the same client, and the contact form's door
  writes one naming the form. Stalwart's web admin (8080) has a door of
  its own too, beside the mail ports' (#195). Callers going to the same
  app port share a door rather than each having one: RustFS's one door
  takes obs and the Envoys onto its S3 API (9000), and its console (9001)
  has none, as only `uz forward` calls it. Stalwart takes the header from the pod's
  loopback alone, where only its gate connects from, so no pod can name a
  client's address any more (before, any pod that reached Stalwart's mail
  ports could). A gate opens the app's connection only once the handshake
  is done, so a caller it turns away never reaches the app at all.
- **What stays by address, and why.** DNS (53, UDP and TCP): UDP can't
  carry TLS, its answers are public, and its TCP port answers the same as
  UDP, so a certificate there would keep out nothing UDP lets in; the
  NetworkPolicy keeps it to the Envoys. Nothing else: `mesh/check` names
  every backend port the Envoys reach by address but DNS's, and names
  none. A policy names a Service's doors, so a route to another port of
  the same Service is named too.
- **The registry** (#196). Its TLS passed through the Envoys (a
  `TLSRoute`) to the registry, so they had no connection of their own to
  add a certificate to. Now it ends at the Envoys, as every site's does:
  an HTTPS listener with the registry's Let's Encrypt certificate and an
  `HTTPRoute` with no limit on a request, so a long push isn't cut off,
  to a gate in the registry's pod. The registry listens on its pod's
  loopback in plain HTTP, its Service has the gate's port alone, and the
  WAF reads its URIs and headers but not its bodies (image layers and
  manifests). Pushes and pulls of a 300 MB layer, `docker login`'s basic
  auth and the nodes' pulls were checked through it on core.
- **The databases** keep CloudNativePG's own TLS, inside each namespace.

The mesh control plane in `system` and the sidecars' xDS port are gone
from the zones: the gates' config is static, written by `uz kube sync`.

### Consequences

- A pod broken into that reaches a backend's address gets nowhere without
  a certificate the backend lets in; the Envoys' key never sits in a file
  on the edge.
- Each gated pod runs one more container, about 18 MB and a few
  millicores of CPU.
- Authorization is per service (who may connect), not per path or
  method; what a caller may do once in is still the app's own check.
- Anyone who can create a cert-manager `Certificate` in any namespace can
  have `uzcode-mesh` sign any identity. Today that is the admins alone (no
  workload's account can); cert-manager's approver-policy would narrow it
  if that changes.
- The gates are ours to keep: an Envoy pinned to the one Envoy Gateway
  runs, a config that `uz kube sync` writes, and `mesh/check` to say what
  isn't gated yet. A mesh would do it for us, at the price above.
- DNS stays by address for good. The TLS of mail and of git over SSH still ends in
  the app, so no firewall looks inside it (Amendment 3); the gate only
  says who may connect.

## Amendment 5: the workspaces that drive reach the API

- **Date:** 2026-12-30
- **Status:** Proposed

### Context

`uz ws up --drive` runs uz in a workspace, where it takes work packages a
person approved (ADR-0005). Some of that work is on the cluster itself: the
etcd snapshots, the controllers' size and memory (#254, #255). Amendment 2
keeps every workspace from the API, so that work has waited for a laptop in
the mesh that is awake and has the keys, and we want to do without those
laptops.

Amendment 2 takes a workspace for a stranger's: anyone runs anything there.
The ones that drive aren't. They are Clusterlean's own, made by an admin, and
hold keys already (the forge's, the board's, a model's).

### Decision

**A workspace that drives reaches the API server on the controllers, on 6443
and nothing else of them, straight from the pod network and not through
`bastion`.** Three things have to agree on it:

- *NetworkPolicy.* `drive-api` picks the pods labelled
  `uzcode.ai/drives=true` and opens the controllers' 6443. `uz ws up --drive`
  sets the label and applies the policy. Every other workspace stays as in
  Amendment 2.
- *Host firewall.* On a `workspace` node the pod guard lets the zone's pods
  on to a controller's 6443. It knows addresses and not labels, so there the
  NetworkPolicies alone keep the other workspaces off the API. A `ci` node's
  guard stays shut, as does every other port.
- *Credentials.* The pod still mounts no service account token. What it may
  do is the kubeconfig in the Secret `workspace/drive`, which `vault-sync`
  makes from the vault, like the providers' tokens beside it (`env.NAME`). uz
  gets them outside `/home`, so they aren't on the volume.

**They run on the `workspace` zone's own nodes,** never beside `worker` or
`ci` pods: a node holds the secrets of every pod on it.

### Consequences

- Work on the cluster needs no laptop, and no way in through `bastion`.
- Whoever gets into a workspace that drives has what its kubeconfig allows,
  and with an admin's that is the cluster. What it reads (an issue, a web
  page, a dependency it builds) is a way to try. What stands against it: a
  package runs only once a person approved its body, and steps that can't be
  undone wait for an answer on the board.
- For workspaces that don't drive, one wall is left before the API where
  there were two, and the API still asks for credentials they don't have.
  A user's workspaces and the ones that drive share the zone's nodes, on
  gVisor. That's fine as long as all of them are the cluster owner's, which
  Amendment 6 makes a rule.

## Amendment 6: the cluster owner, and who starts pods

- **Date:** 2026-12-30
- **Status:** Accepted

### Context

This ADR says "we", "staff" and "Clusterlean" as if they were one thing. For
the cluster `core` they are. But uzcode is open source, and other companies run
it on clusters of their own (ADR-0004, ADR-0007). A rule like "only our own
people" means nothing to them until it says whose.

Amendment 2 also treats a workspace as a stranger's, while Amendment 5 gives
some of them keys to the cluster. Any workspace may drive, so both can't hold.

### Definitions

**Cluster owner:** the organization a uzcode cluster belongs to. It decides
what runs there, holds the admin access, and answers for it. Every cluster has
exactly one. It's usually a company, and can be an association or one person.

- `core` is owned by Clusterlean AB. Where these ADRs name Clusterlean, its
  domains or its machines as part of a decision about a cluster, read "the
  cluster owner" and its own.
- It's not whoever makes uzcode. Clusterlean develops uzcode too, with others,
  and that gives it no rights on another owner's cluster.
- It's not whoever rents out the machines, or helped set the cluster up.
- It's not the role `owner` in IAM (ADR-0004). That's a person, who acts for
  the cluster owner. On a deployment of its own, one IAM holds one company's
  identities, and that company is the cluster owner. On uzcode.ai the cluster
  owner is whoever the cluster's environment belongs to, and an insider is
  someone with a grant there (ADR-0008).

**Insider:** a person the cluster owner has let in to work for it (an employee,
or a contractor it answers for), or an agent working for one. The cluster owner
lets each one in by name, and can take it back. The software it installed on
the cluster (operators, the autoscaler, the CI controller) acts for it too.

**Outsider:** everyone else. That includes the cluster owner's customers, people
who made an account by themselves, whoever opens an issue or a pull request, and
other companies that use uzcode. Having an account doesn't make someone an
insider.

### Decision

**No outsider can start a pod on the cluster, directly or indirectly.** This
holds for every uzcode cluster, with its own cluster owner.

*Indirectly* covers everything that makes a pod for someone: a CI job, a
workspace started from the console, a work package an agent takes, a preview of
a pull request. For each of them:

- *The API.* Only insiders have credentials that can make a pod.
- *Workspaces.* Only insiders have one on the cluster owner's cluster. A
  customer's workspaces run on the customer's own cluster, where the customer
  is the cluster owner.
- *CI.* A job runs only for a commit an insider pushed. The CI controller
  itself refuses a job for a pull request from a fork, whatever the forge's
  settings or an approval there say. An outsider's change runs after an insider
  has read it and pushed it to a branch of the repository.
- *Work packages.* An agent takes only what an insider approved (ADR-0005). An
  issue or a comment by an outsider is text to read, not something to run.

A visitor to a public site causes work in pods that already run, and may make
the autoscaler add one. That's not starting a pod in this sense: the outsider
chooses neither the image nor the command.

An outsider who has to run something gets a cluster of their own. There is no
zone for them in this one.

**The workspace zone is the cluster owner's, and trusted as such:**

- It keeps nodes of its own, with the taint and the admission policy of
  Amendment 2. Nothing else runs there but workspaces and the node's own
  plugins, because workspaces get at more secrets than most pods do.
- Every workspace may drive, so there's one zone for all of them and none
  apart for those that drive.
- Its pods reach the cluster owner's internal sites from inside the cluster,
  not through `bastion` (ADR-0006).
- gVisor, the closed way in, and the walls to the nodes and the product all
  stay. An insider's workspace still runs code nobody has read.

The `ci` zone isn't trusted that way. A job runs dependencies nobody has read
and needs none of this, so it gets no internal sites.

### Consequences

- Another company can read these rules and know which side of them it's on.
- Contributing from outside takes an insider's hand before CI runs.
- Whoever takes over one workspace is on a node with the others, with only
  gVisor between them and the others' keys.
- One account taken over is an outsider with an insider's name. What limits it
  is what each account and kubeconfig may do, not the zone.

### Checked by

A test with an account that has no rights: it asks the API server for a pod, the
console for a workspace on the cluster, and CI for a job by a pull request from
a fork. All three have to fail.

## In uzcode

Here's how far `uz kube` and the uzcode daemon take this today, so you can
build the `core` cluster from it without doing the k3s part by hand.

Found the cluster (hardened by default) and add the zones:

```sh
uz kube enable cp-1 cp-2 cp-3 --control
uz kube enable ingress-1 ingress-2 --to cp-1 --zone ingress
uz kube enable worker-1 worker-2 worker-3 --to cp-1 --zone worker
uz kube enable workspace-1 --to cp-1 --zone workspace
uz kube enable ci-1 --to cp-1 --zone ci
```

What that sets up:

- Hardening is on for every new cluster; `--no-harden` (or `UZ_NO_HARDEN=1`,
  or `no_harden: true` under `uz:` in `config.yaml`) founds one without it.
  It's chosen when the cluster is founded and kept by every node that joins
  later. It gives the k3s defaults of "Implementation notes for k3s":
  `secrets-encryption`, `protect-kernel-defaults` (the daemon writes and
  loads `/etc/sysctl.d/90-kubelet.conf`), kubelet `seccomp-default` and a
  5-minute streaming timeout, Traefik off, embedded etcd across
  the controllers, and the controllers tainted `CriticalAddonsOnly=true:NoExecute`
  so only `system` pods run next to etcd.
- On every cluster, hardened or not, the controllers run the control plane
  and what reads every Secret, and nothing else (#151): root on a controller
  reads every Secret already, so that's where something that reads them all
  exposes nothing more. Once a worker can take the apps, each controller's
  daemon taints its node `uzcode.ai/zone=controllers:NoExecute`, one at a
  time, five minutes apart, after the pods kept on the controllers tolerate
  it. `uzcode-zones` lets only a namespace labelled
  `uzcode.ai/zone-controllers=true` tolerate it (cert-manager, cnpg-system,
  envoy-gateway-system, uz-autoscaler, obs, obs-agents; kube-system isn't
  checked). `uz kube sync -t controllers` fails while another pod runs on a
  controller, or a pod whose ServiceAccount reads Secrets in every
  namespace runs anywhere else.
- Pod Security `restricted` is the default in every namespace but
  `kube-system` (`/etc/rancher/k3s/psa.yaml`); a namespace that needs less
  says so with the `pod-security.kubernetes.io/enforce` label.
- The API server writes an audit log (metadata only, no request bodies) to
  `/var/lib/rancher/k3s/server/logs/audit.log`.
- Network policies for `kube-system`, `default` and `kube-public`, and the
  `ValidatingAdmissionPolicy` `uzcode-zones`, go in as a k3s manifest
  (`/var/lib/rancher/k3s/server/manifests/uzcode-hardening.yaml`). The
  policy lets a pod tolerate a zone's taint only in a namespace labelled
  `uzcode.ai/zone=<zone>`, by value, and refuses any pod outside
  `kube-system` that tolerates every `NoExecute` taint. `uz kube` applies
  the same policy when it puts a node in a zone, so a cluster founded
  without hardening has it as soon as it has zones.
- `--zone` labels the node `node-restriction.kubernetes.io/zone=<zone>`,
  set by `uz kube` as the admin once the node is up (a kubelet can't set it
  on itself). The zones are `ingress`, `worker`, `workspace` (`uz ws`) and
  `ci` (CI jobs). An `ingress`, `workspace` or `ci` node registers tainted
  `uzcode.ai/zone=<zone>:NoExecute`. An `ingress` node gets
  `svccontroller.k3s.cattle.io/enablelb=true`, so ServiceLB (kept, where the
  ADR says `--disable=servicelb`: it publishes Envoy's `LoadBalancer`)
  answers on the ingress nodes only.
- `workspace` and `ci` run code nobody vouched for. Every other node lets
  them in on the API (controllers) and flannel only, not the kubelet or
  node-exporter (`untrusted` in `kube.toml`, kept by `uz kube enable`,
  `replace`, `remove` and `lock`). obs's collectors stay off them. Once a
  cluster has a `workspace` node, `uz ws up` puts workspaces there and
  nowhere else.
- Their pods reach no node at all. Every node's daemon drops new
  connections from their pod ranges to its own addresses (NodePorts
  included), and on their own node whatever they send on to another node
  or to the metadata address (`untrusted_pods` in `kube.toml`, chains
  `UZ_PODS_LOCAL` and `UZ_PODS_FORWARD` in the `mangle` table, ahead of
  kube-router's accepts). The Hetzner CSI node plugin runs on the host
  network, so it still asks the metadata service which server it is on.
- Workspaces (`uz ws up`) get Amendment 2's pod: no service account
  token, the `gvisor-workspace` RuntimeClass once their nodes have it
  (`hostUsers: false` on runc until then, #234), reached through `kubectl
  exec`, the namespace at Pod Security `baseline`,
  and the NetworkPolicy `workspaces` (DNS, the internet, the edge's 80, 443
  and Forgejo SSH port; nothing of the cluster). `uz ws up` and
  `uz kube sync` write the policy from the nodes the cluster has at the
  time, so a new node is kept out from the next run on. `uz ws up --drive`
  adds `drive-api` (Amendment 5), also from the nodes at the time: after a
  change of controllers, run it again.
- CI on Forgejo Actions with `uz ci`:

  ```sh
  uz ci enable                  # the controller, the namespaces and policies
  uz ci up uzcode               # a pool for the uzcode organization's jobs
  uz ci up ci-test --scope uzcode/ci-test --label debian=debian:trixie --max 1
  uz ci ls                      # the pools, and the jobs running now
  uz ci logs 301 -f             # follow a job's runner
  uz ci check                   # prove the jobs can't reach the nodes
  ```

  `uz ci enable` makes `ci` and `ci-system`, a Forgejo account `uz-ci`
  whose token only the controller (`uz ci serve`, a Deployment on the
  untainted workers) holds, and the jobs' NetworkPolicy `ci-jobs`, the
  same as the workspaces'. Each job runs in a pod of its own on the `ci`
  nodes, in the image its pool gives its `runs-on` label, with the runner
  binary copied in first, so any image with a shell will do. A pool sets
  its scope (an organization or a repository), labels, `--max` jobs at a
  time, `--cpu`, `--memory` and `--timeout`. Pools live in the user config
  (`~/.config/uzcode/kube/<context>/ci.yaml`) first: `uz ci apply` delivers
  them, `uz ci save` takes in what the cluster has, `uz ci down` removes
  one, `uz ci disable [--purge]` all of it. `uz kube sync` keeps `ci-jobs`
  up to date with the nodes. The job pods run on the `gvisor` RuntimeClass
  once every `ci` node carries `uzcode.ai/gvisor=true` (#235; runc with
  `hostUsers: false` until then): `uz ci enable` tells the controller,
  `uz kube sync` keeps it up to date, and the controller logs which kernel
  the jobs get and, on runc, the nodes it waits for.
- No outsider's job gets a pod (Amendment 6). Before the controller starts
  one, it asks Forgejo which run the job is from and where that run comes
  from. From a pull request from a fork (`pull_request_target`, a comment on
  one and AGit included), it takes the job itself and ends it as failed, with
  the reason in the job's log. No setting, trust or approval in Forgejo
  changes that: someone who may write to the repository reads the change and
  pushes it to a branch there. A job whose origin can't be told is refused
  the same way. Forgejo 15 doesn't name a job's run, so there the run's
  public page says which jobs are a fork's. In a repository that isn't
  public nobody can read that page, so once it has a fork's run that didn't
  succeed, all its jobs are refused. Forgejo 16 and later name the run, which
  ends that.
- `uz kube outsider` is Amendment 6's test. A throwaway account asks the API
  server for a pod, the console for a workspace on the cluster (in its trial,
  and holding nothing), and CI for a job through a fork's pull request with a
  workflow of its own, once more after Forgejo was told to trust it. All of
  it has to fail, and an insider's push to the same throwaway repository has
  to run its job. It takes about five minutes and removes what it made.
- gVisor is in force for everything that takes the internet's traffic or
  runs untrusted code, and enforced (#238). `uz kube sync` makes the
  `gvisor`, `gvisor-hostnet` and `gvisor-workspace` RuntimeClasses
  (`-t sandbox`) and the `ValidatingAdmissionPolicy` `uzcode-sandbox`: in
  a namespace labelled `uzcode.ai/sandbox=required`, a new pod whose
  `runtimeClassName` isn't one of them is refused, whoever makes it. Each
  role labels its own namespace while its pods run on gVisor, from the
  same decision that gives them the class: the Envoys'
  (`envoy-gateway-system`), `dns`, `mail`, `forgejo`, `registry`,
  `console`, `iam`, `rustfs`, `clusterlean` (#240), `workspace` and `ci`.
  The sites no role deploys carry the label in their own manifests (#244):
  `evgnomon` (evgnomon.org and archive.uzcode.ai's proxy) and
  `idiomatic-rs`. (clusterlean.net serves no page; `lib/infra`'s `nginx`
  test site is for a new cluster, and carries the label too.)
  A pod there that takes nothing from the internet says so with
  `uzcode.ai/sandbox=exempt` on itself: the console's, IAM's and
  idiomatic.rs's Postgres, the Envoy Gateway controller and its
  certificate job, and uz's own probes and copy pods. `gvisor: false` in the user config (or
  `forgejo_gvisor`, `registry_gvisor`, `console_gvisor`, `iam_gvisor`,
  `rustfs_gvisor`, `clusterlean_gvisor`) puts a role back on runc and takes its namespace's label off with it; a
  node without gVisor does the same until its `uzcoded` has it. Nothing
  sets one today: `gvisor` is `true` by default, on every cluster.
- No node's NodePorts (30000-32767) take the internet. kube-proxy sends a
  NodePort on to a pod before the host firewall's `INPUT` chain sees it,
  so ServiceLB's `LoadBalancer` would otherwise answer on its NodePorts to
  anyone, beside 80 and 443. With the firewall on, every node's daemon
  drops new connections to them in `mangle PREROUTING` (`UZ_NODEPORTS`)
  unless they come from its pods (ServiceLB passes the edge's ports on to
  them from a pod), the other trusted nodes, the mesh or an `allow` rule.
  `uz net firewall status` shows it, and warns about a node that takes
  SSH, the API or its NodePorts from anyone.
- `uz kube sync -C -t isolation` proves the untrusted zones are kept out.
  `isolation/zones` starts a probe pod in `workspace` (and `ci`) on each of
  the zone's nodes, treated like the workloads there, which tries every
  node's own ports (22, 2379-2380, 5001, 6443, 6444, 9100, 10250, 10256)
  at its addresses and on the pod network, every NodePort, the metadata
  address and every Service but DNS and the edge, and expects them closed;
  the internet and the edge's HTTPS, and expects them open.
  `isolation/pods` fails on a pod there with a service account token,
  `hostUsers` not false, host namespaces, hostPath, privileged mode, a
  hostPort or no NetworkPolicy on its egress. `isolation/internet` probes
  every node's public addresses from the machine it runs on: the cluster's
  own ports and NodePorts on all of them, mail, DNS and the web on the
  nodes that aren't the edge, and the edge's 443 has to answer. The
  internal sites' port (8444, ADR-0006) has to be closed on all of them and
  on the edge's Floating IPs. SSH and 6443 aren't probed from there: from a mesh member they go through the
  bastion. `uz ws check` runs the workspace half on its own.
- `uz kube sync` runs the edge first (`envoy_gateway`): Envoy Gateway's
  controller on the controllers, with tolerations for `CriticalAddonsOnly` and
  `uzcode.ai/zone=controllers`;
  one `GatewayClass` (`uzcode`) whose `EnvoyProxy` merges every Gateway onto
  one fleet of Envoys, a DaemonSet on the ingress nodes (on the workers when
  there are none) in `envoy-gateway-system`, labelled
  `uzcode.ai/zone=ingress`, behind one `LoadBalancer` with
  `externalTrafficPolicy: Local`. The Envoys mount no service account token;
  the one they fetch xDS with is for the controller's audience, which the
  API server refuses, and `envoy_gateway/verify` checks both. The roles'
  HTTP names each get a Gateway with cert-manager's annotation, an
  `HTTPRoute`, and a redirect on the `edge` Gateway's port 80, where
  cert-manager's HTTP-01 answers go too; the registry's is one of them
  since #196, its TLS no longer passed through. On a cluster that still runs Traefik the roles keep
  their Ingresses for it, and delete them once it's off.
- Mail and DNS go through the edge too (Amendment 1), once Traefik is off:
  each role brings a Gateway with TCP (and for DNS, UDP) listeners and
  `TCPRoute`s and `UDPRoute`s to a `ClusterIP` Service, and gives up its
  own ServiceLB `LoadBalancer`. Envoy passes the bytes through, so TLS on
  every mail port ends at Stalwart and no mail key sits on `ingress`.
  A `BackendTrafficPolicy` has Envoy open each mail connection with the
  PROXY protocol (v2), so Stalwart no longer has to sit on the node that
  answers; since #193 the header reaches Stalwart through its gate
  (Amendment 4), and its mail listeners take it from the pod's loopback
  alone. The mail name then points at the ingress nodes, while reverse
  DNS and SPF stay with the worker Stalwart sends from. Forgejo's SSH
  port, when it's on, is a `TCPRoute` the same way.
- Every role's pods run under restricted Pod Security, as numbered users
  with no capabilities and the runtime's seccomp profile: Stalwart,
  PowerDNS, the console (and its Postgres), Forgejo, the registry, RustFS
  and obs. A volume a pod wrote as root before is handed to its user's
  group the first time it starts so (`fsGroupChangePolicy: OnRootMismatch`).
  obs's two collectors read the host (`/proc`, `/sys`, `/var/log`), which
  no standard but `privileged` allows, so they run in a namespace of their
  own, `obs-agents`, labelled `privileged`, on every VM but the ingress
  nodes, where every pod runs under `restricted`. The ingress nodes do the
  collectors' work from the host instead. Logs (#25): the daemon there
  tails the containers' logs and the journal and writes them to
  VictoriaLogs, whose Service names the zone (`uzcode.ai/host-logs:
  ingress`). Node metrics (#26): the daemon runs Debian's node_exporter
  (the same program, the same metric names) on the node's own pod-network
  address at port 9110, which the host firewall keeps to VictoriaMetrics'
  pods; its Service names the zone (`uzcode.ai/host-metrics: ingress`),
  and it scrapes them as the `node-exporter-hosts` job. Each collector
  left the ingress nodes once every one was seen doing its work, and then
  `obs-agents` lost its `uzcode.ai/zone=ingress` label for good. The
  roles that keep data on a volume (and Stalwart's sending address) stay
  off the ingress nodes.
- Every role's namespace denies by default (`deny-by-default`, #24) and
  lets in only what its pods use. Each backend's (console, iam,
  clusterlean, forgejo, registry, rustfs, mail, dns) takes the Envoys and
  its own pods (`from-the-edge`; and `obs` for rustfs, where it keeps its
  dashboards; clusterlean's contact form on mail's submission ports; the
  CloudNativePG operator at the databases), once Traefik is off. `obs`
  takes its own pods, vl-collector's writes, the ingress nodes' hosts'
  writes to VictoriaLogs (from their pod-network addresses) and the API
  server's proxy from the controllers' pod-network addresses;
  `obs-agents` nothing. The ingress nodes' own node metrics are on their
  hosts, where the host firewall, not a NetworkPolicy, lets VictoriaMetrics
  alone in. The
  Envoys take anyone, their controller the Envoys and VictoriaMetrics;
  cert-manager, cnpg-system and uz-autoscaler their metrics, scraped by
  VictoriaMetrics. The webhooks (cert-manager, CloudNativePG, Envoy
  Gateway) take anyone on their port only: the API server calls them from
  whichever controller it runs on, and one the autoscaler just replaced
  isn't in a policy until the next sync. `netpol/check` fails on a role's
  namespace that doesn't deny by default, and `netpol/probe` tries every
  port of every role's pod from `default` and finds only the Envoys and
  the webhooks open. Going out (#188), the namespaces whose pods need no
  API server (clusterlean, forgejo, registry, rustfs, mail, dns) reach
  DNS, their own pods, the gates they call through the mesh, the edge
  from inside, and the internet but the cluster's ranges, every node's
  address and the metadata address (kube-router has no FQDN rules, so
  that is as close as it gets, as in the untrusted zones);
  `netpol/egress-probe` proves it from each of them. The namespaces with
  a pod that talks to the API server keep their egress open until the
  controllers' addresses are kept current without a sync (#217).
- Calls through the edge are mTLS (Amendment 4, #10): `uz kube sync`
  keeps the CA (`mesh/ca`: cert-manager's ClusterIssuer `uzcode-mesh`)
  and the Envoys' certificate, which the EnvoyProxy presents to the
  backends. clusterlean.com's `web`, the console, its API and IAM (#190),
  Forgejo's web (#192), the mail ports and git over SSH (#193), and
  Stalwart's web admin and RustFS's S3 API (#195) take
  them through their gates only: each Service's port for the edge is a
  door of the gate (15443; Stalwart's 15025, 15465, 15587, 15993 and
  15995, one for each mail port, and 15080 for its web admin; Forgejo
  SSH's 15022, on `forgejo-http`), a `BackendTLSPolicy` has the Envoys
  check the gate's certificate on those ports, and the namespace's
  `from-the-edge` lets the Envoys in on them alone. RustFS's console
  (9001) no longer takes the Envoys at all.
  The mail doors take the Envoys' PROXY protocol header and pass it on to
  Stalwart, whose mail listeners trust 127.0.0.0/8 and nothing else; the
  contact form's door writes the form's. `mail/install` sets the
  listeners before the pod rolls for the new doors, so both change on
  the same start. Each gate opens the app's connection only after the
  handshake (Envoy's `upstream_connect_mode`), which SMTP and IMAP,
  where the server speaks first, are fine with. The API's Service keeps its own port 8000
  for the console beside it, and `forgejo-http` its 3000, which only the
  namespace's own pods reach. Forgejo's chart takes no init containers of
  ours, so its gate is a plain container beside Forgejo rather than a
  native sidecar. A pod with no
  certificate, or a valid one for another service, fails the handshake.
  `mesh/check` checks the CA, the Envoys' certificate and every gate's
  policy, and names each backend of an HTTP, TCP or TLS route the Envoys
  still reach by address alone, but DNS, which stays so by design. It
  also holds the certificate every gate and caller serves, which each says
  in its log, against the one its Secret has (#276); between syncs
  `MeshCertificateEnding` fires for one with less than a day left.
  `mesh/probe` proves the refusal on every sync (#194): in each namespace
  with a gate, a throwaway pod with a short-lived certificate from the CA
  for an identity no gate lets in tries every door of every gated pod,
  with no certificate and with its own, and each must end the handshake
  with an alert; the pod, the Certificate and its Secret are gone after,
  under `--check` too.
- Runtime detection (#31): Falco, not Tetragon, on the host of every
  node, ingress nodes too, installed and kept running by the daemon (its
  `runtime` module): a host service, not a privileged pod, so the edge
  keeps running none. Falco's modern eBPF probe is in its binary (no
  kernel module, no headers, no driver download; the nodes' kernels have
  BTF), it takes an event's pod, namespace and image from k3s's
  containerd with no API token (Tetragon names pods by watching the
  API), and its stable rules are a tuned set ready to use, where
  Tetragon's policies would all have to be written. On a busy 2-CPU
  worker it takes about 120 MB and 1-4% of one CPU, without dropping
  events. The package is Falco's own, pinned by version and SHA-256 in
  the daemon (no apt source of theirs on the nodes, so a new Falco
  comes with a new daemon); falcoctl's rule updates and Falco's web
  server are off. The rules are Falco's stable ones and uzcode's own:
  `Shell exec'd into a container` sees `kubectl exec` with a shell,
  terminal or not (the stable `Terminal shell in container` only with
  one), but the roles' probes that run one. Falco writes its events as
  JSON to the journal; the daemon's logs module sends them to
  VictoriaLogs from every node (its Service says
  `uzcode.ai/runtime-events: *`, and its NetworkPolicy lets every
  node's pod-network address in), taken apart into fields
  (`falco.rule`, `falco.k8s.pod.name`, ...). `vmalert-logs`, a second
  vmalert that asks VictoriaLogs, fires `RuntimeDetection` for each
  node, rule and pod with events in the last minute, to the same
  webhook. `obs/verify` names any node Falco's heartbeat (every 15
  minutes) hasn't come from.
- kube-bench (#32): every node runs it on its host every 6 hours, from
  the daemon's `bench` module, not as kube-bench's Job, which needs the
  host's PID namespace and files and so couldn't run on the edge. The
  package is kube-bench's own (0.17.0), pinned by SHA-256 in the daemon;
  the profile is the newest k3s one, `k3s-cis-1.11`, at the lowest CPU
  and I/O priority (about 2 minutes on a controller, a second on a
  worker). A controller checks master, etcd, controlplane, node and
  policies, a worker its node. Each result is a journal entry
  (`kube-bench`, fields `BENCH_*`), sent to VictoriaLogs with Falco's
  events as `bench.*`. A check that fails where it passed before on that
  node is `bench.regressed`, and `vmalert-logs` fires
  `KubeBenchRegression` while a node's latest result for it is one;
  `obs/verify` names a node with no run in 6h30m. The k3s profile reads
  the components' flags from k3s's `Running kube-apiserver ...` log line,
  so a run once the journal has dropped it can't tell, and none of its
  failures count as regressed. What the first run on core found (core
  was founded without hardening):
  - 1.2.1 FAIL, a real one: with an `authentication-config` (our OIDC
    login) k3s leaves out its own `--anonymous-auth=false`, so the API
    server took anonymous requests (`/version`, `/readyz` answered
    anyone who reached it). Fixed: the daemon passes the flag with the
    config. 4.2.1 passes with it too (the k3s profile reads the API
    server's line for the kubelet's check; the kubelets' own config
    already had anonymous off).
  - 4.2.4 FAIL, kube-bench's mistake: it reads `--read-only-port=0"` from
    k3s's log line with the closing quote, and `0"` isn't 0. The kubelets
    run with the port off. Marked known in the daemon (`KNOWN`), so it's
    counted apart and never alerts.
  - 1.2.30 FAIL on core only: `service-account-extend-token-expiration`
    is turned off by hardening, which core was founded without. That,
    and no Secrets encryption, Pod Security default or audit log on core
    (1.2.16-1.2.19, 1.2.27, 1.2.28 come back WARN), is #189.
  - The other WARNs are checks kube-bench leaves to a person (most of
    section 5, the policies), and none of the 14 INFOs is a finding.
- The `staff` zone (Amendment 3, #185): what only staff do, IAM's
  management API (`/iam/*`, `iam.manage`) and the API's
  `POST /servers/sync` (`catalog.sync`), isn't on the internet. On the
  sites' own port 443 Envoy answers those paths itself with the apps' own
  404 (an `HTTPRouteFilter`), whatever token comes with them. The same
  names serve them on port 8443, a listener of the site's Gateway with
  the same certificate, to the bastions' Floating IPs only (a
  `SecurityPolicy`; anyone else gets 403). The ingress nodes' firewall
  keeps it so a step earlier (#187): the Envoys' Service says the port
  and the bastions (`uzcode.ai/staff-port`, `uzcode.ai/staff-sources`),
  and each ingress node's daemon drops a new connection to 8443 on its
  addresses, the Floating IPs too, from anyone but those, the nodes, the
  pods and the mesh, so from the internet the port doesn't answer at all.
  A bastion with
  `tcp:8443:kube-edge` in its gateway (the ingress groups' Floating IPs)
  passes the port on, so from a mesh member it's
  `https://iam.clusterlean.com:8443/iam/roles`. The console's hosts page
  syncs the catalog there, so it does for staff on the mesh and nobody
  else. Every staff call, let through or not, is a line under the
  `audit` target in IAM's and the API's logs: who, what, from where and
  how it went. `uz-iam iam` through `kubectl exec` stays the break-glass
  way.
- `uz kube traefik off cp-1 cp-2 cp-3` turns k3s's Traefik off on a
  cluster founded without hardening, one controller at a time (each
  restarts k3s and serves again before the next), and waits for k3s to
  remove it; new controllers follow.
- Workers join with a one-hour bootstrap token (`k3s token create --ttl 1h`),
  never the server token; one that has it from before gets a bootstrap token
  the next time it's enabled.
- `bastion` is a mesh host with a gateway (`uzcode_gateway`, e.g.
  `tcp:6443:kube-controllers` and `tcp:22:kube-nodes`) and the daemon's
  keys-only ssh module. Mesh members steer just those ports into the
  tunnel, and the bastion passes them on from its endpoint's address
  (SNAT to it), so that's the address the nodes see. A group's bastion
  has its Floating IP as its endpoint (ADR-0002, #111), so the
  allow-lists naming it hold across a replacement.
- No internet access to the control plane. A new cluster's API is locked
  from the first boot: `uz kube enable --control` gives every controller
  `api_from` = the bastions that pass 6443 on (none means the nodes only),
  and controllers that join later take the founder's. `uz kube lock`
  does the same for a cluster founded before, or after a new bastion
  (`--from` adds more sources; `uz kube unlock` opens it again). The
  list lives in the user config, as `api_from` of the controllers' group
  (ADR-0002, #60): `lock` keeps it there, and `lock`, `enable --control`
  and `replace` deliver it from there, so a new controller comes up
  locked even when no controller is left to copy it from.
- The host firewall lets the nodes in by role: every node takes the
  others on the kubelet (10250), node-exporter (9100, for obs) and
  flannel (UDP 8472, 51820, 51821); a controller takes them on 6443 too,
  and etcd (2379-2380) from the other controllers only. The nodes' kube
  settings say which peers are controllers (`controllers` in
  `/etc/uz/kube.toml`); `uz kube enable`, `replace` and `remove` keep it,
  and `uz kube lock` learns it from the cluster for nodes set up before.
  A node that doesn't know the roles yet still lets the others in on
  every port. `uz net firewall status` shows each node's ports.
- kubectl goes through the bastion, never straight to a controller:
  `uz kube connect` (and `enable --control`) only writes a kubeconfig
  when a bastion passes 6443 on to the controller and this machine is in
  the mesh, so its traffic to 6443 rides the tunnel. The context logs in
  with `uz kube login` where the cluster offers it; the admin certificate
  goes into a kubeconfig only from a cluster that doesn't yet, with a
  warning.
- The bastion takes WireGuard only from its allow-list:
  `uz net firewall wg-from bastion home.example.net 198.51.100.0/24`.
  Addresses, CIDRs and DNS names (a home router's DDNS name); the daemon
  looks the names up again every minute, keeps a name's last addresses
  while it doesn't resolve, and lets the mesh's members with an endpoint
  in either way. `ssh-from` takes DNS names the same way.
- The bastion's SSH takes the mesh only:
  `uz net firewall ssh-from bastion --mesh` closes 22 on its public
  address, once this machine reaches its SSH over the tunnel, and points
  the `bastion` ssh alias at its mesh address (the public one is kept in
  a comment, with the host key under it, for break-glass: give that
  address to a new host).
- The bastion keeps its firewall when its daemon stops:
  `uz net firewall keep-on-stop bastion`. A crash or the restart of
  `uz daemon install` leaves 22 and 51820 closed to everyone off the
  allow-list, and the tunnel up, so SSH over the mesh still works.
  Other hosts open up when their daemon stops, so a dead daemon can't
  lock anyone out. After a reboot the rules are back on the daemon's
  first pass; in the seconds before, nothing listens on 51820 and SSH
  takes keys only.
- Floods from one address are slowed down at the ingress nodes (#29):
  every host's firewall holds each address (an IPv6 one by its /64) to
  128 connections at once and 32 new ones a second, after a burst of
  128, on every port anyone may reach: the sites, mail, DNS (UDP too),
  git over SSH and whatever else the cluster publishes through a
  `LoadBalancer`, which the daemon reads every minute. It's a chain of
  its own in `mangle PREROUTING`, ahead of ServiceLB and Envoy; the
  nodes but the untrusted zones', the pods and the mesh aren't limited.
  `uz net firewall limits HOST` changes or turns them off, kept in the
  inventory like the rest. Each Gateway holds its connections to 4096 per
  Envoy, so a flood on one site leaves the others theirs.
- The console and the uzcode API mount no Kubernetes token, and reach
  the hosts only through the daemons' outbound relay (each controller
  dials the API; nothing listens on the hosts for it).
- `uz kube sync -C` proves it (`-t control_plane`): each controller's
  daemon notes on its node whether its API is locked
  (`uzcode.ai/api-from: locked|open`; locked takes `api_from` and the
  host firewall on), and the check probes every node's public addresses
  (its own, or its Hetzner server's) on 10250 and 2379-2380 from the
  machine it runs on. It fails on an open or unknown API, or a port that
  answers. 6443 isn't probed: from a mesh member it goes through the
  bastion, which is let in.
- SSH the same way (`-t isolation`): every node's daemon, a worker's too,
  notes whether its SSH takes the internet (`uzcode.ai/ssh-from:
  locked|open`; locked takes the host firewall on and SSH from the bastion
  or an `ssh-from` list), with the kubelet's own credentials, which change
  its own Node only. `isolation/internet` fails on a node that says open
  or nothing.

- kubectl on an admin's own machine logs in with `uz kube login` (#153): a
  token of 15 minutes, signed on the controllers for a login at IAM and a
  signature by that machine's key together. Neither alone gets one. There's
  no passkey in it, by the owner's choice; the way in without the cluster is
  the admin certificate in the recovery kit.

Not done by uzcode (yet), and left to the managed services or to you:

- The WAF, load balancer, managed IdP, database, Cloud NAT, observability
  and the object-locked audit bucket (nothing ships the audit log there yet).
- The blocklist fed by Spamhaus DROP and Stalwart's bans (#183, #184)
  (Amendment 3).
- The staff port closed in the ingress nodes' firewall to all but the
  bastions, ahead of Envoy's own check (#187, Amendment 3). Staff tokens
  are behind a passkey touch at IAM (#186).
- Image builds and registry pushes from CI jobs (#63), and the internal
  edge that takes the registry off the internet (#64).
- Default-deny network policies for your own namespaces, and default-deny
  egress for the roles' (#24 left it open; see above).
- The kubelet from the controllers (and the node obs scrapes from) only:
  today every node reaches every other node's 10250 and 9100 (#39).
- sshd itself bound to the bastion's mesh address (the firewall alone
  keeps 22 off its public address today), short-lived SSH certificates,
  and a limit on what the bastion reaches out to.
- An egress policy that keeps the console's pods off 6443 (#41).
- Hardening an existing cluster in place: k3s needs `secrets-encryption` the
  same on every controller, so found a new cluster and move over (and the
  same the other way round: a hardened cluster stays hardened).
- Turning Traefik back on doesn't move mail and DNS off the edge again:
  `uz kube sync` gives the HTTP names their Ingresses back, and the mail
  and DNS `LoadBalancer`s wait for the ports Envoy holds.
