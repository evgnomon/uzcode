# uz daemon and uz kube

Every host runs one service, `uzcode.service` (`uzcoded run`), and features
are modules of it: the WireGuard mesh, k3s, the firewall. uz only puts the
daemon on a host and hands it files; the daemon sets things up itself and
retries until it can.

HOST below is an inventory name or any ssh destination (`[USER@]HOST` or an
alias from `~/.ssh/config`, like the ones `uz vm` writes).

## uz daemon

```bash
uz daemon install web1                  # web1 is an ssh alias already
uz daemon install web1 root@203.0.113.5 # name, and where ssh reaches it
uz daemon install --all                 # reinstall every inventory host (roll out a new version)
uz daemon reload web1 web2              # converge every module now, and say how each did
uz daemon reload --all
uz daemon register web1                 # have it call home to uzcode.ai (needs UZ_UZCODE_API_KEY)
```

`install` takes `uzcoded` from the GitHub release of this uz, checked
against SHA256SUMS; run inside a uzcode checkout, it builds it from the
checkout instead. Running it again reinstalls. The mesh stays off until
`uz net mesh add` and `apply` (see `net.md`).

## uz kube

k3s on your hosts, run by the daemon. The daemon has to be there first.

```bash
uz kube enable cp-1 --control           # a one-node cluster, added to kubeconfig
uz kube enable cp-1 cp-2 cp-3 --control # HA control plane (embedded etcd), founded by the first;
                                        # list the whole control plane every time you grow it
uz kube enable w-1 w-2 --to cp-1        # workers
uz kube enable ws-1 --to cp-1 --zone workspace  # a zone: ingress, worker, workspace or ci
                                        # (ingress/workspace/ci are tainted; workspace/ci
                                        # reach the others on the API and flannel only, and
                                        # their pods reach no node's port nor 169.254.169.254)
uz kube enable cp-1 --control --version v1.31.4+k3s1   # a given k3s release
uz kube connect cp-1 [--name prod] [--server ADDR]     # add to kubeconfig and switch kubectl
uz kube status cp-1                     # settings, k3s and the nodes
uz kube replace old-1 new-1 [--via cp-1] [--no-drain]  # swap a host, same role, keeps quorum
uz kube remove w-2 [--via cp-1] [--no-drain]           # out of the cluster for good
uz kube disable w-2                     # stop k3s, keep its data
uz kube disable w-2 --purge             # uninstall k3s and delete its data
uz kube lock cp-1 cp-2 cp-3 [--from SRC]  # API for the nodes and the bastion only; nodes by role
uz kube unlock cp-1 cp-2 cp-3           # the API open to anyone again: ask: true
uz kube config [CONTEXT...]             # point kubectl at the API's Floating IP
uz kube login                           # kubectl with no credential on disk: a login at IAM and this
                                        # machine's key in the keyring; --machines, --remove NAME.
                                        # The first run opens a browser, so it's the user's to run
uz kube context add NAME [--from CTX] [--replace]  # a context that logs in that way; --replace takes
                                        # the old one's certificate out: ask: true
uz kube traefik off cp-1 cp-2 cp-3      # k3s's own Traefik off, so Envoy Gateway takes 80 and 443
                                        # (a cluster founded without hardening); `on` brings it back
```

The pods of the workspace and ci zones never reach a node: every node's
daemon drops what their pod ranges send to its own addresses (NodePorts
too), and on their own node anything they send on to another node or to the
metadata address (`UZ_PODS_LOCAL` and `UZ_PODS_FORWARD` in the `mangle`
table, on with the firewall off too). `enable --zone`, `remove` and
`replace` hand the nodes the ranges (`untrusted_pods` in `kube.toml`);
`uz kube lock` hands them out again from what the cluster lists. The
`kubernetes` Service is a controller's 6443, so those pods have no API
either. `uz kube sync -C -t isolation` proves it: a probe pod from each
zone's nodes, a check of the pods there (no token, nothing of the node, a
NetworkPolicy), and a probe of every node's public addresses from this
machine. The probe pods come and go in check mode too.

A new cluster's API is locked from the start: only the nodes and the
bastions (mesh hosts whose `uzcode_gateway` has `tcp:6443`) reach 6443,
and etcd takes the controllers only. `connect` needs this machine in the
mesh and a bastion passing 6443 on, so kubectl never goes straight to a
controller. `lock` is for a cluster founded before that, or after a new
bastion; it also teaches every node which peers are controllers.

`remove`, `replace` and `disable --purge` change the cluster for good:
`ask: true`. Use `--via CONTROLLER` when the host can't be reached any more.

Node groups (ADR-0002): every node is in a group that keeps itself at its
size, by the autoscaler. They live in
`~/.config/uzcode/kube/<context>/groups.yaml`; `uz kube group -h` shows what
a group looks like.

```bash
uz kube group                           # the groups, their nodes, and why one can't be placed
uz kube group check                     # is groups.yaml right? touches nothing
uz kube group apply                     # deliver it, and the providers' credentials
uz kube group save                      # take back what the cluster has
uz kube group add workers [--provider upcloud --location de-fra1]  # one more node
uz kube group remove ci-3f9a1c          # drain it, delete its node and server; another one comes
uz kube group rotate workers [NODE]     # replace them one at a time, new first
uz kube group adopt                     # put nodes made by hand into their groups
uz kube group passkeys pull             # the admins' new passkeys, into groups.yaml
uz kube group verify --dry-run          # what the heal test would kill
```

`add` costs money, `remove` and `rotate` delete servers, `apply` can do all of
that, and `verify` kills live nodes on purpose: `ask: true`. To have fewer
nodes, make the group's size smaller: after `remove`, the autoscaler makes
another one.

Volumes, and what goes in and out:

```bash
uz kube volume                          # every claim, where it is, what uses it
uz kube volume move forgejo/forgejo-data --to fsn1 --dry-run
uz kube volume move forgejo/forgejo-data --to fsn1     # the app is down for the last copy only
uz kube volume move forgejo/forgejo-data --purge       # delete the old volume it kept
uz kube egress                          # the egress Floating IPs, and what leaves from them
uz kube exposure [--json]               # what the cluster answers to the internet: run it off the mesh
uz kube exposure --targets > t.json     # on the mesh: what to try; then `--from t.json` outside
uz kube outsider [api|console|ci]       # prove that no outsider starts a pod, by trying it
```

Backups, the recovery kit and bringing back a lost cluster are in
`recovery.md`.

Day to day:

```bash
uz kube sync -C                         # what the cluster would get from the user config
uz kube sync                            # configure the current context (asks; -y to skip)
uz kube sync --context prod -t hcloud_csi
uz kube sync -t forgejo -e forgejo_host=git.example.com
uz kube logs                            # last 100 lines of the last hour, all containers
uz kube logs -n obs -e --since 2h       # one namespace, errors only
uz kube logs -p backend -c migrate --since 2d
uz kube logs -l app.kubernetes.io/name=web
uz kube logs timeout -healthz           # words to look for (LogsQL filters work too)
uz kube logs --json --tail 500          # for reading in a script
uz kube logs pods                       # how much each pod logged (also namespaces, nodes, fields)
uz kube usage                           # CPU, memory, disk, network per node, namespace, top pods
uz kube usage -n shop -t 20 --no-color
```

`uz kube sync` reads its settings from the user config: the top level for
every cluster, `kube.<context>` for one (e.g. `forgejo_host`,
`registry_host`, `rustfs_host`), and `-e` wins over both. Like `uz sync`, it
has `-t`, `-s`, `-l`, `-C`, `--graph`.

Don't use `-f`/`--follow` or `usage -w` without `background: true`: they
don't end.

Every cluster command takes `--context NAME` or `UZ_KUBE_CONTEXT`. For
anything uz has no command for, plain `kubectl` works on the same contexts.
