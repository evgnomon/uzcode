<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# uz net mesh

`uz net mesh` makes a program on one machine reachable through an IP address and
port on another machine, over a WireGuard mesh.

There's no client/server "mode" to pick. Every host runs the same commands;
what a host actually does - hold a public endpoint, forward traffic to a
peer, or just run its own program - falls out of its config, not a flag you
set up front. That means you can bootstrap any host first, in any order, and
grow the mesh to more hosts later without touching the ones already running.

There are two ways to run it, and they answer the same question
differently. **Managed** (below) keeps the whole mesh in one topology file
and hands out addresses from there. **By hand** (further down) has you
name every address yourself, which is fine for two machines and is where
addresses start to collide once there are more.

## Install

```sh
cargo build -p uz-daemon --release     # the binary lands in ../../target/release/uz-net-mesh
```

That is all the control node needs - no Ansible run required to install
anything.

## The uzcode daemon

Every host runs one service, `uzcode.service`, which runs one binary:
`uzcoded run`. What it does is the sum of its modules, and the mesh is
the first of them - more (think cluster setup, log collection) slot in
next to it as the daemon grows, without a new service or a new binary.

Each module knows what it needs and gets the host there by itself. The
mesh module waits for a config and a key in `/etc/uz`; once they show
up it installs WireGuard (and iptables, if you forward ports), and brings
the tunnel up. If something isn't there yet it leaves a note in the
journal and tries again a minute later - it never takes the service
down. It converges again straight away on `systemctl reload uzcode`,
and whenever its config changes.

The daemon also listens on a small control socket,
`/run/uzcode/uzcoded.sock`, so your own tools can nudge it too - even
from another machine over ssh:

```sh
uz daemon reload edge          # from your machine: a host in the inventory, or any ssh alias
ssh root@edge uzcoded reload  # the same thing by hand
# mesh: ok
```

It answers once every module has had its turn, one line each, and exits
non-zero if any of them hit an error - handy in scripts. The socket is
root-only, same as `systemctl reload`. If you'd rather not go through
`uzcoded`, it's one line in and the answer back:
`echo reload | socat - UNIX-CONNECT:/run/uzcode/uzcoded.sock`.

### The firewall

The daemon also closes the host down. One of its modules owns an inbound
`iptables` chain (`UZ_FIREWALL`) and, by default, drops everything except
SSH - no settings file needed. It applies to IPv4 and IPv6, and keeps the
loopback interface, established traffic, the DHCP client, and the
WireGuard listen port and tunnel interface open, so turning it on doesn't
break the mesh or the host's own network.

Open a port, or move SSH off 22, from wherever you run `uz`:

```sh
uz net firewall status                      # every host: what they all share, then the rest
uz net firewall status edge                 # what gets in, from where and why
uz net firewall status edge --raw           # the same, plus the iptables rules
uz net firewall allow edge tcp:443          # from anywhere
uz net firewall allow edge udp:8000-8100:10.0.0.0/8
uz net firewall allow edge tcp:443:2001:db8::/32   # IPv6 source
uz net firewall ssh-port edge 2657          # sshd isn't on 22
```

Each of those keeps the settings in your inventory first (`uzcode_firewall`
in `~/.config/uzcode/inventory/host_vars/edge.yml`), then writes
`/etc/uz/firewall.toml` on the host and reloads the daemon there, which
reapplies the chain. So your allow-lists, DDNS names included, live in
your config next to everything else, and a rebuilt host gets them back with
`uz net firewall apply edge`. Settings made before the inventory kept them
are taken in with `uz net firewall save`. The module never touches a rule
it doesn't own, so anything else on the host keeps its own firewall
rules. Because the daemon is the rules' owner now, it also turns off an
enabled `nftables.service` (whose config usually `flush ruleset`s
everything) so nothing wipes them out from under it. Stop the daemon and
the chain goes away, so a host you can't reach otherwise doesn't stay
locked.

### Kubernetes

Want a cluster? The daemon can turn a host into a Kubernetes controller
with [k3s](https://k3s.io), and you only ever talk to `uz kube`:

```sh
uz kube enable edge --control    # a one-node cluster, and kubectl pointed at it
kubectl get nodes
```

That's the whole thing. `enable` writes `/etc/uz/kube.toml` on the host
and reloads the daemon there, which downloads k3s, starts it and keeps it
running. Then it waits for the cluster to come up and adds it to your
`~/.kube/config` (or the first file in `$KUBECONFIG`) as a context named
after the host, and switches kubectl to it. Your other contexts are left
alone.

Need it to survive losing a machine? List three (or five) hosts and you
get one highly available control plane with embedded etcd. The first one
founds it - an existing single-node cluster works fine as the founder, k3s
moves its data over - and the rest join:

```sh
uz kube enable edge cave attic --control
```

When you grow it later, list the whole control plane again; it's safe to
run as often as you like.

Want more room for your pods? Add workers - that's what `enable` does
without `--control`. They run your workloads and leave running the
cluster to the controllers:

```sh
uz kube enable box-1 box-2 --to edge
```

The daemon on each worker installs k3s as an agent and joins `edge`
with the cluster's token, which `uz kube` fetches for you. Workers run
the same k3s release as the controller unless you pass `--version`.
Done with one? `uz kube remove box-1`.

Machines get old, so swapping one is a single command, controller or
worker:

```sh
uz kube replace cave den
```

`den` joins in `cave`'s role at the k3s release the cluster already
runs. Once it's ready, `cave` is drained, its node (and etcd member) is
deleted, and k3s is wiped there. The rest of the cluster forgets
`cave`'s address, and anyone who joined through it joins through another
controller now. If `cave` founded the control plane, another controller
takes over that role. Controllers that have to restart for this do it one at
a time, so the control plane keeps its quorum the whole way. Swapping
your only controller works too: it moves to embedded etcd first so `den`
can join it. It finds every node through the cluster itself, so hosts
you only know by an ssh alias are told too, makes sure `cave` is out of
etcd, and moves your kubectl contexts over to `den`. Is `cave` already
dead? Add `--via edge` (any controller still up) and it goes on without
it.

`uz kube remove cave` does the second half on its own, for when you're
shrinking rather than swapping.

Lost two of your three controllers at once? The one left gets the
cluster back by itself. Its daemon watches etcd, and once there's been
no quorum for 10 minutes, the other controllers are silent and the rest
of the cluster still answers, it resets etcd on its own data and becomes
the only member (from its newest snapshot, or the newest in your
snapshot bucket, if its data is gone too). The API is back, the
controller notes when on its Node (`uzcode.ai/etcd-reset`), and the
autoscaler drops the dead controllers and brings new ones in, one at a
time. A controller that's only cut off
from the others never does this, so you don't end up with two clusters.
Every controller that watches says so on its Node
(`uzcode.ai/quorum-recovery`).

Your kubeconfig doesn't have to care which controllers you have, either.
Give the controllers' group a Floating IP for the API (`floating_ips:
[{for: api}]` in its groups.yaml; `uz kube group apply` makes it) and run
`uz kube config`: every controller answers on that address, the bastion
passes it on, and kubectl talks to it from then on. The autoscaler keeps
it on a controller whose API answers `/readyz`, and moves it the moment
that one stops, so killing the controller holding it costs `kubectl` a
few seconds, with no change to your kubeconfig. After a quorum reset the
controller left takes it as soon as its API is back.

A few more things you can do:

```sh
uz kube connect edge                 # (re)add the cluster to your kubeconfig
uz kube connect edge --server k8s.example.com --name prod
uz kube config prod                  # point prod at its API's Floating IP
uz kube status edge                  # settings, k3s, and the nodes
uz kube enable edge --control --version v1.31.4+k3s1   # pin (or upgrade to) a release
uz kube disable edge                 # stop k3s, keep its data
uz kube disable edge --purge         # uninstall k3s and wipe it
uz kube replace cave den --no-drain  # swap without waiting for pods to move
uz kube remove box-1 --via edge      # take out a host that is already gone
```

It plays nicely with the rest of the daemon. If the hosts are in the
WireGuard mesh, the controllers talk over the tunnel; if not, pod traffic
between them is encrypted with flannel's WireGuard backend. The firewall
opens the API (6443), lets pods reach their host, and lets the other
nodes in - nothing else. k3s runs as its own `k3s.service`, so
restarting or upgrading the daemon never takes your cluster down.

### Admin tokens, signed on the controllers

kubectl in an admin shell from uzcode.ai logs in with a short-lived ID
token, and here's the nice part: nobody outside your controllers can
make one. When the controllers group has `oidc`, each controller's
daemon runs the token signer. Its key is made on a controller and kept
in the kube-system Secret `uzcode-signer`, so it never leaves them, and
the API server reads its public half from the signer on its own host
(`https://127.0.0.1:6449`, with a certificate made there).

The signer signs only for a fresh touch of one of your admin passkeys, on
a challenge it issued just then. You make the passkey on uzcode.ai
(Account, Admin passkeys); `uz kube group passkeys pull` takes it into
groups.yaml next to `oidc.admins`, and `uz kube group apply` delivers it.
A token lasts 15 minutes, and the shell trades its session for fresh ones
without another touch for up to 12 hours. Until the first of its tokens
works against the API server, the API server takes tokens from the
`oidc.issuer` you had too; from then on, only the signer's.

kubectl on your own machine gets its tokens there too, with `uz kube
login` and no passkey. The signer wants two things at once: your login at
IAM, which it checks against IAM's own keys, and a signature by that
machine's key on a challenge it issued just then. It knows the machines
from the kube-system Secret `uzcode-admin-machines`, which `uz kube login`
adds each one to, once. So does `uz kube connect` (and `enable --control`
and `replace`): on a cluster with this login, the context it writes holds
no key, and the admin certificate stays on the controllers. Only a cluster
that doesn't have it yet, like a brand new one, gives you its certificate,
and a warning with it. The token goes back sealed to a key made for
that one login, so the API carrying it can't use it. Take a machine off with `uz kube login --remove
NAME`, and it's out within 15 minutes.

### The edge's logs

The ingress nodes are where the internet knocks first, so nothing there
should hold more than it needs. Instead of a privileged log collector pod
with an API token, the daemon on an ingress node ships the node's logs
itself: every container's log from `/var/log/pods` (namespace, pod and
container read from the path) and the host's journal (k3s, the kernel,
the daemon, sshd), to the cluster's VictoriaLogs. Turn on `obs` in
`uz kube sync` and it just happens: the role marks VictoriaLogs' Service
with the zones that ship this way, and the daemon finds it with
kube-proxy's read-only credentials. `uz kube logs --node ingress-1` shows
them next to everything else.

Every other node sends the part of its journal you need when k3s falls
over: `k3s.service` (or `k3s-agent.service`), the daemon, systemd's own
lines and the kernel's, so reading why a controller's k3s died takes a
query, not a debug pod:

```sh
uz kube logs --since 1d 'host:controllers-*' 'journal.identifier:k3s' '"leaderelection lost"'
```

The kubelet's volume chatter is left out, and k3s's floods of 503s are
held to a few lines a minute. When systemd says k3s exited on its own,
`vmalert-logs` fires `K3sExited`, with the node and the exit status.

It remembers how far it got in `/var/lib/uzcode/logs.json`, and only once
VictoriaLogs took the lines, so a restart or a rotated file loses nothing
and sends nothing twice.

### The edge's metrics

Same idea for node metrics: no privileged node-exporter pod with the
host's `/proc` and `/sys` on the ingress nodes. The daemon there installs
Debian's `prometheus-node-exporter` and has it listen on the node's own
address on the pod network (port 9110), which only the cluster can reach,
and the host firewall lets in VictoriaMetrics' pods there and nobody else,
not even the other pods. It's the same node_exporter with the same
filters, so your dashboards and alerts don't notice the move.
VictoriaMetrics scrapes it as `node-exporter-hosts`, with each node's
`node` label. Turn on `obs` in `uz kube sync` and it just happens; turn
it off and the daemon stops node_exporter again.

### Runtime detection

Every node of your cluster watches itself with Falco, on the host, so a
shell someone `kubectl exec`ed into a pod, a binary that wasn't in the
image or a write under `/etc` gets seen, on the edge too, without a
privileged pod there. The daemon installs Falco's package (a pinned
version, checked against its SHA-256), runs it with the modern eBPF probe
(no kernel module), uzcode's configuration and rules, and keeps it
running. It needs no API token: pod and namespace come from containerd.

With `obs` on, each node's daemon sends Falco's events to VictoriaLogs,
and `vmalert-logs` turns them into a `RuntimeDetection` alert, to the same
webhook as the others. To see them:

```sh
uz kube logs --since 1h 'journal.identifier:=falco' 'falco.rule:*'
```

One thing is logged but doesn't alert: gVisor attaching to its own
processes with ptrace, which it does thousands of times a day. Any other
ptrace does, also from a pod that dresses up as gVisor.

### A kernel of their own for the edge

The pods that take connections straight from the internet, Envoy,
Stalwart and PowerDNS, can run on gVisor, so a bug in one of them lands in
a sandbox kernel, not the node's. The daemon installs gVisor (a pinned
release, checked against its SHA-512) on every node and adds it to k3s's
containerd as two runtimes: `runsc`, network and all, and
`runsc-hostnet`, with the host kernel's sockets in the pod's own network
namespace, for the pods `uz` reaches with `kubectl port-forward`. Once
containerd has them it labels the node `uzcode.ai/gvisor=true` and
`uzcode.ai/gvisor-hostnet=true`. `uz kube sync` makes the `gvisor` and
`gvisor-hostnet` RuntimeClasses, which only schedule onto those nodes.
Workspaces have a third, `gvisor-workspace`, and a controller's daemon
makes that one by itself, so they run on gVisor on a cluster you set up
from uzcode.ai too, where you never have to run a sync.

The edge pods move onto them on the next `uz kube sync` once every node
is labelled: the Envoys onto `gvisor`, PowerDNS and Stalwart onto
`gvisor-hostnet`. A gVisor pod keeps running across a restart of k3s,
as the daemon puts gVisor's shim on k3s's PATH before it labels the node.
`gvisor: false` in your config keeps them on runc. It costs CPU: on core
the Envoys spend about five times what they did on runc per request, and
a new connection takes a few milliseconds more (see #233 for the
numbers).

Forgejo and the registry, right behind the edge, follow them (#236):
Forgejo onto `gvisor-hostnet`, so `uz forward forgejo` still reaches it,
the registry onto `gvisor`. `forgejo_gvisor: false` or `registry_gvisor:
false` keeps one of them on runc. Git spends three to four times the CPU
there, so Forgejo packs every repository each day, which more than makes
up for it; an image push or pull takes about a third longer.

The console, its API and IAM (the login page and OpenID Connect issuer)
go onto `gvisor` too (#237): nothing port-forwards to them, so they get
gVisor's network stack as well. `console_gvisor: false` or `iam_gvisor:
false` keeps one on runc; their Postgres stays on runc, as nothing from
the internet reaches it. Idle, each pod spends about 30 millicores more
than on runc (a few before) and 25 to 60 MiB more memory.

RustFS and clusterlean.com with its contact form follow (#240): RustFS
onto `gvisor-hostnet`, since `uz forward rustfs`, `uz fs`, `uz ci` and
obs reach its S3 API with `kubectl port-forward`; the site onto `gvisor`.
`rustfs_gvisor: false` or `clusterlean_gvisor: false` keeps one on runc.
The site spends about 50 millicores more per pod there, and RustFS, idle,
five to ten times its 50 on runc (#245 looks for why).

And they stay there (#238). `uz kube sync` puts the admission policy
`uzcode-sandbox` on the cluster, and each of those roles, the workspaces
and CI label their namespace `uzcode.ai/sandbox=required` while their
pods run on gVisor. A new pod there that isn't on a gVisor RuntimeClass
is refused, so a role change, a new chart or a hand-made pod can't land
on runc unnoticed. What takes nothing from the internet (the Postgres
above, the Envoy Gateway controller) carries `uzcode.ai/sandbox=exempt`.

Falco on the host sees the sandbox's calls, not those of the programs
inside it.

### kube-bench, every few hours

Hardening that held on the day you set it up can quietly stop holding: a
flag dropped in an upgrade, a file that got the wrong mode. So every node
checks itself against the CIS benchmark of k3s with kube-bench, on the
host, every 6 hours. The daemon installs kube-bench's own package (a
pinned version, checked against its SHA-256) and runs it at the lowest
CPU and I/O priority: a controller checks its control plane, etcd, node
and policies, a worker its node. Each check's result goes to the journal
(`journalctl -t kube-bench`), and with `obs` on, to VictoriaLogs.

A check that fails where it passed before is a regression, and
`vmalert-logs` fires `KubeBenchRegression` for it, to the same webhook,
until a run finds it passing again. A check that never passed (something
your cluster doesn't do) shows in every run without alerting. To see the
last runs, and what failed:

```sh
uz kube logs --since 7h 'journal.identifier:=kube-bench' 'bench.summary:=true'
uz kube logs --since 7h 'journal.identifier:=kube-bench' 'bench.status:=FAIL' --json
```

### Calling home

Got a handful of hosts and want to see them all in one place? Have them
call home to uzcode.ai:

```sh
export UZ_UZCODE_API_KEY=...        # from https://uzcode.ai; or uzcode_api_key under uz: in config.yaml
uz daemon register edge cave         # or --all for every host in the inventory
```

Within a minute each host shows up in the console with the daemon's
version, the OS, the uptime and how each module is doing (`mesh: ok`,
`kube: error: ...`), and it checks in every five minutes after that, so
you can tell at a glance which box went quiet.

Your API key stays on your machine. `register` asks uzcode.ai for a
one-time token for each host and hands it over in `/etc/uz/callhome.toml`.
The daemon registers with it, keeps the secret it gets back in
`/var/lib/uzcode/callhome.toml`, and throws the token away. A host only
sends what's listed above, plus a hash of its machine id so a reinstall
keeps its place. Nothing from the mesh, the firewall or the cluster is
sent. Running your own uzcode API? Point at it with `--uzcode-api URL`
(or `UZ_UZCODE_API`, or `uzcode_api` under `uz:` in `config.yaml`).
A fork with releases of its own? `uzcode_repo` has `uz daemon install`
download uzcoded from there; [uz's README](../uz/README.md#running-uzcode-yourself)
has them all.

It's off until you run `register`. To stop a host calling, remove it in
the console. The daemon notices on its next check-in and stops for good,
until you register it again.

## Quick install

Got a box with systemd and ssh access? One command puts the daemon on
it, binary and systemd service:

```sh
uz daemon install edge root@203.0.113.10
```

Run it from anywhere. It checks that the host is reachable and runs
systemd, adds it to the inventory, downloads the static `uzcoded` for
the host's architecture from the release your uz came from on
git.clusterlean.com (checked against the release's `SHA256SUMS`), copies
it over and runs
`uzcoded setup` there, which installs the binary and the unit. No
vault, no keys, no addresses. Run it again for the same name and it just
reinstalls - the service is restarted only when something changed.
`uz daemon install --all` does that for every host, which is how a new
version of the daemon rolls out.

Working on the daemon itself? Run it from inside a checkout of this repo
and it builds `uzcoded` from your checkout instead. That needs the
host's musl target. rustup adds both
`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` on its own
(see `rust-toolchain.toml`), and an arm host's build links with the
`rust-lld` that comes with Rust, so an x86_64 control node needs no cross
compiler for it.

Already have the box as an ssh alias (servers made with uzcode.ai get
one in `~/.ssh/config.d/`)? Then the name is all it needs:

```sh
uz daemon install worker-2
```

The mesh starts out off. When you want the host in it, add it to the
topology and hand every member the result:

```sh
uz net mesh add edge -endpoint vpn.example.com   # -endpoint only for a public host
uz net mesh apply
```

Automatic package installs use apt-get, so they happen on Debian-family
hosts; anywhere else, install `wireguard-tools` (and `iptables` for
forwards) yourself and the daemon picks them up on its next start.

The rest of this page is what that does under the hood.

## Managed: one topology, addresses handed out from it

The mesh lives in `~/.config/uzcode/inventory` (under `$XDG_CONFIG_HOME`
if you set it) - your own multi-file Ansible inventory, kept out of the checkout,
that is the single place recording which hosts exist and what address
each one holds:

```text
~/.config/uzcode/inventory/hosts.yml                       who is in the mesh
~/.config/uzcode/inventory/group_vars/uzcode/main.yml     the inputs you set: network, port, MTU
~/.config/uzcode/inventory/group_vars/uzcode/secrets.yml  every host's private key (ansible-vault);
                                                           not there when they are in your password vault,
                                                           in the store `mesh` (`uz secret get mesh`)
~/.config/uzcode/inventory/host_vars/<host>.yml            one host's address, public key, endpoint, services
```

You don't have to create it: the first `uz daemon install` or
`uz net mesh add` starts an empty one with sensible defaults
(`10.10.0.0/24`, port 51820), and never touches it again after that.

An address can only be picked safely by something that can see every
other host, so nothing picks one on the host itself. `uz net mesh add` does
it centrally:

```sh
# a host with a public IP others dial
uz net mesh add edge -endpoint vpn.example.com -ansible-host 203.0.113.10

# a host behind NAT, which only dials out
uz net mesh add laptop -ansible-host 198.51.100.4
```

Each `add` reads the whole topology, takes the lowest free address in
`uzcode_network`, mints that host's WireGuard keypair, and records it:
the address and public key into `host_vars/<host>.yml`, the host into the
`uzcode` group, and the private key into the vaulted `secrets.yml` under
the host's name. Nothing is touched on the host itself yet, and the same
address is never handed out twice - it can't be, since there is only one
place that hands them out.

Declare what should be reachable by editing the host's `host_vars` file -
name the mesh member, not its address:

```yaml
# host_vars/edge.yml - public port 80 goes to laptop's 8080
uzcode_services:
  - name: web
    protocol: tcp
    remote_bind: "0.0.0.0:80"
    peer: laptop
    local_port: 8080

# host_vars/laptop.yml - "I run web on 8080"
uzcode_services:
  - name: web
    protocol: tcp
    local_port: 8080
```

Then hand every member the topology:

```sh
uz net mesh apply
```

That works out each member's `config.toml` from the whole topology on
your machine, takes its private key out of the vault, and drops both on
the host with `uzcoded join`, which reloads the daemon - and the
daemon's mesh module sets the mesh up from there. A host that's down doesn't stop the
rest; run `apply` again for it later. Peers are never written
down: each host gets a `[[peer]]` for every other member automatically,
with an `endpoint` only towards the ones that publish one, so the two
sides of a link cannot drift apart.

Growing the mesh is `uz net mesh add phone` and another
`uz net mesh apply`; every existing host picks the new member up as a
peer. Nothing else has to be edited.

The vault password is the `vault` of your `uzcode` secret store (`uz
secret get uzcode`), which opens from the desktop keyring, so `apply`
runs with nobody at the terminal and the password never lands on disk
here. A `vault_password_file` in `ansible.cfg` or
`ANSIBLE_VAULT_PASSWORD_FILE` wins over it, as with ansible; being
executable, such a file is run and its stdout used. `uz net mesh add` and `apply` read and write
the vault themselves - no ansible needed on your machine - but find the
password just like `ansible-vault` run from this directory would, and
the file stays one you can open with `ansible-vault edit`. The vault is only opened once a host has the mesh on. Swap the body of
that script for your own secret store.

## By hand: expose one port through a public host

Two machines: `laptop` runs a program on `127.0.0.1:8080`; `edge` has a
public IP and should serve it on port `80`. Here you pick the addresses,
so keeping track of which are taken is on you - that is the part the
managed flow above takes over.

**1. Generate each host's keypair and exchange descriptors.** Both machines
need the `uz-net-mesh` binary plus `wireguard-tools`, `iproute2` and `iptables`
already installed - `uz-net-mesh` does not install them. Order doesn't matter -
run these in either order, on either machine:

```sh
# on edge (has a public IP others can dial)
sudo uz net mesh export -address 10.10.0.1/24 -endpoint vpn.example.com:51820 -out edge.peer.toml

# on laptop (behind NAT, dials out - no -endpoint)
sudo uz net mesh export -address 10.10.0.2/24 -out laptop.peer.toml
```

Copy `edge.peer.toml` to `laptop`, and `laptop.peer.toml` to `edge` (scp,
chat, USB stick - it's not secret, no private key is ever in it).

**2. Import each other as peers:**

```sh
# on laptop
sudo uz net mesh import edge.peer.toml

# on edge
sudo uz net mesh import laptop.peer.toml
```

**3. Declare the service.** On `laptop`, say what's running locally; on
`edge`, say where public traffic should go:

```sh
# on laptop: "I run web on my port 8080"
sudo uz net mesh forward web tcp 8080

# on edge: "public port 80 forwards to laptop's port 8080"
sudo uz net mesh forward web tcp 80:laptop:8080
```

**4. Bring it up, on both:**

```sh
sudo uz net mesh up
```

`edge` sees a forward rule in its own config and turns on IP forwarding and
DNAT automatically - nothing else told it to. Now open `http://vpn.example.com/`
from another machine. Make sure `edge`'s firewall allows UDP `51820` and TCP
`80` in from the internet.

## Growing the mesh

Adding a third host (say `phone`, also served through `edge`) doesn't touch
`laptop` at all:

```sh
# on phone
sudo uz net mesh export -address 10.10.0.3/24 -out phone.peer.toml
# copy phone.peer.toml to edge, edge.peer.toml to phone

# on edge
sudo uz net mesh import phone.peer.toml
sudo uz net mesh forward api tcp 443:phone:9000

# on phone
sudo uz net mesh import edge.peer.toml
sudo uz net mesh forward api tcp 9000
sudo uz net mesh up

# on edge, to pick up the new peer/service
sudo uz net mesh reload
```

A host can hold public endpoints for some peers while being a plain leaf of
another - there's nothing that stops one config from having both kinds of
`[[service]]` entries.

## Command reference

Fleet (on the control node, inside a checkout - `add` touches only the topology,
`apply` delivers it to the members):

```text
uz net mesh add NAME [-endpoint HOST[:PORT]] [-address IP] [-ansible-host HOST]
                   [-ansible-user USER] [-inventory DIR] [-vault-password-file FILE]
                                     put a host into the mesh: allocate its address,
                                     mint its keypair, record it in the inventory
uz net mesh apply [NAME...]         hand every member (or those named) its key and
                                     config; its daemon sets the mesh up from there
```

`-address` pins a host to a specific address instead of the next free one,
and is refused if it is taken or outside `uzcode_network`. `-endpoint`
without a port gets `uzcode_listen_port`.

Setup (on the host, mutate its config):

```text
uz net mesh export  [-out FILE] [-address CIDR] [-endpoint HOST:PORT]
                                     write this host's descriptor
uz net mesh import  DESCRIPTOR_FILE add the host behind a descriptor as a peer
uz net mesh forward NAME PROTO PORT
uz net mesh forward NAME PROTO [BIND:]PORT:PEER:PEER_PORT
                                     declare a service, or a forward rule to a peer
uz net mesh unforward NAME          remove a service/forward declaration
uz net mesh forget ADDRESS...       take addresses out of a delivered config
                                     (`uz net forget` finds them for you)
```

Apply (act on the config already on disk):

```text
sudo uz net mesh up     bring up the tunnel, and DNAT rules for any forward rules
sudo uz net mesh down   tear down the tunnel and any DNAT rules
sudo uz net mesh reload reapply the config to a running tunnel
uz net mesh status      show the tunnel and forwarding state, and whose each
                        address is that goes through the tunnel
sudo uz net mesh validate check the config file without applying it
```

Low-level (rarely needed directly - `export` calls these for you):

```text
sudo uz net mesh pubkey          print this host's WireGuard public key
sudo uz net mesh genkey [-force] (re)generate this host's WireGuard keypair
```

The `forward` port mapping reads left to right: everything before the last
two colons is where traffic arrives; `PEER:PEER_PORT` is where it goes. One
segment (`8080`) means "this is what I run"; four segments
(`0.0.0.0:443:phone:9000`) mean "this public port goes to that peer's port".

## Useful systemd commands

```text
sudo systemctl start uzcode
sudo systemctl stop uzcode
sudo systemctl reload uzcode     # every module converges again now
sudo uzcoded reload              # the same, and prints how each module did
sudo journalctl -u uzcode        # what each module did, or is waiting for
```

The configuration is root-only at `/etc/uz/config.toml`. `uz-net-mesh` refuses
to use a less protected file because it may contain a WireGuard preshared
key. `export`/`import`/`forward`/`unforward` all rewrite the file in place
(via a validated encode), so hand-written comments don't survive past the
first command that touches it - `configs/*.example.toml` in this repo are
kept as annotated references instead.

## Troubleshooting

- **No connection:** confirm both descriptors were imported on the correct host (`uz net mesh validate` lists peer/service counts).
- **No handshake:** confirm the dialing side can reach the endpoint host's address:port over UDP.
- **Handshake but no web page:** confirm the local program is listening on the port named in `forward`, the edge host's firewall allows the public port, and `uz net mesh status` shows the DNAT rule.
- **Two hosts on the same address:** `uz net mesh apply` refuses to start and names both hosts. Fix the offending `host_vars` file; `uz net mesh add` won't allocate on top of a topology that already clashes either.
- **Configuration error:** run `sudo uz net mesh validate` and follow the message - it reports every problem in the config at once, not just the first one.

## For developers

- `src/main.rs` contains the CLI; `src/flags.rs` is the flag parser behind it.
- `src/inventory/` reads and extends the mesh topology (address allocation, host_vars, the vault).
  `src/inventory/yamledit.rs` adds a host to `hosts.yml` as text, so the file's comments survive.
- `src/config.rs` loads/validates/mutates `config.toml` and the peer descriptor format.
- `src/forget.rs` is `uz net forget`: what uz wrote here for servers that left their cluster.
- `src/wg.rs` manages the WireGuard interface.
- `src/iptables.rs` manages DNAT/forwarding rules for hosts with forward-rule services.
- `src/keys.rs` manages this host's persistent WireGuard keypair.
- `src/remote.rs` stages files and runs commands on a host over one ssh connection (or locally).
- `cargo test` covers the parts that decide things: address allocation, config validation,
  rule building, forward-spec parsing and the `hosts.yml` edit.
- `src/inventory/render.rs` derives one host's `config.toml` from the topology.
- `src/bin/uzcoded.rs` is the daemon binary: `run`, `setup`, `join`, `reload`.
- `src/daemon/` is the daemon: the loop and the `Module` trait in `mod.rs`, what every module can use
  (packages, root-owned files) in `host.rs`, the control socket (`uzcoded reload`) in `control.rs`,
  and one file per module - `mesh.rs` today. A new feature is
  a new module there, listed in `modules()`.
- `src/app.rs` brings the tunnel and forwards up and down; the mesh module and `uz net mesh up` both use it.
- `src/install.rs` is `uz daemon install`: build `uzcoded`, copy it, run `uzcoded setup`, per host.
- `src/reload.rs` is `uz daemon reload`: run `uzcoded reload` on each host over ssh.
- `src/bin/uz-daemon-ctl.rs` is the control node's `uz daemon` binary: `install`, `reload`.
- `src/setup.rs` is `uzcoded setup` (install the binary and unit) and `uzcoded join` (hand each bundle
  section to its module, then reload).
- `src/bundle.rs` is what the control node delivers to a host, one section per module.
- `src/apply.rs` is `uz net mesh apply`: a bundle to every member, then `join` there.
- `init/systemd/uzcode.service` is the unit `setup` installs (it is compiled into the binary).
- `~/.config/uzcode/inventory` is the topology itself; `uz net mesh apply` hands it to every member.
