<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# infra

What runs on top of a uzcode k3s cluster (`uz kube`): cert-manager for
Let's Encrypt certificates, a small nginx site on your domain so you
can see the whole path work end to end. Traffic comes in through the
edge, Envoy Gateway (`uz kube sync -t envoy_gateway`): its controller sits
on the controllers, and the Envoys that face the internet hold no
Kubernetes credentials at all. Your private container registry is one
more step on top: `uz kube sync -t registry` (below).

```
k8s/cert-manager/   chart values (the ClusterIssuer is the edge role's)
k8s/nginx/          nginx in its own namespace on gVisor: Deployment, Service, Gateway, routes
dns.sh              points a name's A records at the nodes the edge answers on
bootstrap.sh        installs everything and updates DNS
```

Tools: `uz`, `kubectl`, `helm`, `cf` (Cloudflare CLI, mise `npm:cf`), `dig`.
Your settings live in `~/.bashrc.d/infra.sh`, credentials in
`~/.bashrc.d/cloudflare.sh`:

```bash
# ~/.bashrc.d/infra.sh
export INFRA_DOMAIN=example.com   # a zone on your Cloudflare account
```

## Bring it up

With your kube context on the cluster:

```bash
source ~/.bashrc.d/infra.sh
source ~/.bashrc.d/cloudflare.sh
lib/infra/bootstrap.sh
```

It installs the edge (`uz kube sync -t envoy_gateway`) and cert-manager,
points `$INFRA_DOMAIN` at the public IPv4 addresses of the nodes the edge
answers on, installs nginx, waits until public DNS agrees, and only then
adds the ClusterIssuer on a new cluster. Until the issuer exists
cert-manager asks Let's Encrypt for nothing, so it never validates against
stale DNS.

Running it again changes nothing. Added or replaced a node? Just
`lib/infra/dns.sh` to fix the records.

## Taking the test site down

The nginx page is only there to show you the cluster works. Once you've
seen it, one command takes it off again:

```bash
kubectl delete namespace nginx
```

Everything it made lives in that namespace: the Deployment, Service,
Gateway, both routes and the certificate with its `nginx-tls` secret. Your
domain's A records stay (they're what `registry.` and `s3.` CNAME to, and
mail and TXT records are untouched), so nothing else changes; the domain
just has no page any more. Don't run `bootstrap.sh` again afterwards unless
you want the page back: it installs the test site each time.

Put something of your own in there? Look before you delete:

```bash
kubectl -n nginx get all,gateway,httproute,certificate   # only the test site?
kubectl -n nginx get referencegrant                      # none: nobody else can use its certificate
```

## The edge

`uz kube sync -t envoy_gateway` runs Envoy Gateway's controller on the
controllers and one Envoy on each ingress node (each worker, on a cluster
without zones). Every role gets its own Gateway for 443 on the one
`uzcode` GatewayClass, so they all share one fleet of Envoys and one
load balancer, and the `edge` Gateway in `envoy-gateway-system` takes port
80: the roles' HTTP-to-HTTPS redirects and cert-manager's HTTP-01 answers.

On a cluster that still runs k3s's Traefik, Envoy waits behind it, since
Traefik's ServiceLB pods hold 80 and 443. The roles keep their Ingresses
for Traefik next to their Gateways until it's gone, so moving over is:

1. `uz kube sync`: Envoy Gateway, and every role's Gateway and routes.
   Run `k8s/cert-manager/install.sh` too, for its Gateway API support.
2. `uz kube traefik off cp-1 cp-2 cp-3` (every controller): it turns
   Traefik off one controller at a time, so etcd keeps its quorum, and
   waits for k3s to remove it. Envoy's ServiceLB pods take the ports,
   after a short outage. The hosts' daemons need to know the setting:
   `uz daemon install` them first if they're older than this.
3. `uz kube sync` again: the roles delete what they left for Traefik, the
   issuer answers through the edge, mail and DNS give up their own
   `LoadBalancer`s for TCP and UDP listeners on the edge, and every
   backend's namespace only takes connections from the Envoys.
4. `uz mail configure` right away: Stalwart takes the Envoys' PROXY
   protocol (mail through the edge fails until it does), and the mail
   name points at the edge. `mail/verify` tells when it's still to do.
5. `lib/infra/dns.sh` for each name, then check every host.

## Settings for `uz kube sync`

Everything below is switched on from your user config
(`~/src/github.com/<you>/config/config.yaml`, also at `~/.config/uzcode`),
so a plain `uz kube sync` keeps the whole cluster in shape. Settings
for one cluster go under `kube.<context>`; settings at the top level count
for every cluster:

```yaml
kube:
  cp-1:
    registry_host: registry.example.com
    registry_dns_target: example.com
    obs_enabled: true
    obs_alert_webhook: https://agent.example.com/alerts
```

Want to try something once first? `-e key=value` wins over the config for
that run. A long config can be split up: `include: [kube.yaml]` (or a
directory of `*.yaml`) pulls other files in, and the including file wins.

## Your registry

A private registry for your own images, with its images on a 10Gi Hetzner
Cloud Volume, so it can move to another worker and take them along:

```yaml
kube:
  cp-1:
    registry_host: registry.example.com
    registry_dns_target: example.com
```

```bash
source ~/.bashrc.d/cloudflare.sh
uz kube sync -t registry
```

`registry_dns_target` makes the name a CNAME to your domain, so it follows
the workers by itself. Want more room? `registry_size: 50Gi` grows the
volume (it never shrinks).

The first run makes one login, user `uzcode` with a random password, and
keeps it in a secret. Log in from your machine:

```bash
kubectl -n registry get secret registry-auth -o jsonpath='{.data.password}' \
  | base64 -d | docker login registry.$INFRA_DOMAIN -u uzcode --password-stdin
docker tag myapp registry.$INFRA_DOMAIN/myapp:1
docker push registry.$INFRA_DOMAIN/myapp:1
```

To pull from it inside the cluster, give the namespace a pull secret:

```bash
kubectl -n myns create secret docker-registry registry \
  --docker-server=registry.$INFRA_DOMAIN --docker-username=uzcode \
  --docker-password="$(kubectl -n registry get secret registry-auth -o jsonpath='{.data.password}' | base64 -d)"
```

and add `imagePullSecrets: [{name: registry}]` to the pod spec.

New password? Edit `password` in `registry/registry-auth`, then
`kubectl -n registry rollout restart deploy/registry`.

## Your object storage

S3-compatible object storage with [RustFS](https://rustfs.com), on a 10Gi
Hetzner Cloud Volume, so it can move to another worker and take your
buckets along. Handy for backups, uploads, or anything that speaks S3:

```yaml
kube:
  cp-1:
    rustfs_host: s3.example.com
    rustfs_dns_target: example.com
```

```bash
source ~/.bashrc.d/cloudflare.sh
uz kube sync -t rustfs
```

The S3 API is at `https://s3.example.com` (path-style), and inside the
cluster at `http://rustfs.rustfs.svc:9000`. The first run makes random
root keys and keeps them in a secret:

```bash
kubectl -n rustfs get secret rustfs-root -o jsonpath='{.data.access-key}' | base64 -d
kubectl -n rustfs get secret rustfs-root -o jsonpath='{.data.secret-key}' | base64 -d
```

From your machine, `uz fs cp` copies files and directories in and out,
the way `cp` and `scp` do: `<bucket>:` is a bucket, anything else is a local
path. It finds the name and the keys on the cluster, so there's nothing to
set up:

```bash
uz fs mb backups
uz fs cp db.tar.gz backups:2026/
uz fs cp -r scripts backups:
uz fs ls backups:2026/
uz fs cp backups:2026/db.tar.gz .
uz fs cp -r backups:scripts ~/restore/
uz fs rm -r backups:2026/
```

Copying the same directory again is quick: files that are already there
with the same content are skipped, so only what changed goes over the wire.

The web console stays private; `uz forward rustfs` brings it to
http://localhost:9001/rustfs/console/. Need more room? `rustfs_size: 50Gi` grows the
volume (it never shrinks).

## Your mail server

Your own mail, with [Stalwart](https://stalw.art) (SMTP, IMAP and JMAP in
one), on a 10Gi Hetzner Cloud Volume, so it can move to another worker
and take your mail along:

```yaml
kube:
  cp-1:
    mail_host: mail.example.com
    mail_node: worker-1        # optional: keep Stalwart on this worker
```

```bash
uz kube sync -t mail
```

The web admin is at `https://mail.example.com/admin`. The first run makes a
recovery admin, user `admin` with a random password:

```bash
kubectl -n mail get secret mail-admin -o jsonpath='{.data.password}' | base64 -d
```

Log in and go through Stalwart's wizard: use `mail.example.com` as the
hostname and keep the HTTP listener on 8080 (the edge talks to it). Then
add your domain, and let `uz mail configure` do the part that decides
whether your mail is trusted:

```bash
source ~/.bashrc.d/cloudflare.sh
uz mail configure -C     # see what it would change
uz mail configure
```

It points `mail.example.com` at the worker Stalwart answers on, and gives
each domain its MX, SPF, DKIM, DMARC (`p=reject`; `mail_dmarc_policy`
changes it), TLS reporting and the SRV records mail apps look for. It
also sets the workers' reverse DNS to the mail name on Hetzner, hands the
mail ports the Let's Encrypt certificate the cluster gets for the name, and
switches off Stalwart's own DNS, DKIM rotation and ACME, which would fight
it. A domain whose NS records aren't Cloudflare's gets the records to add
by hand instead. Run it again after adding a domain, once the certificate
is first issued, and if Stalwart moves to another worker.

The worker's address is the mail name's, so Stalwart moving would leave DNS
behind. `mail_node` pins it to one worker so that never happens; without
it, the role's check fails as soon as the mail name and the mail ports
disagree, and `uz mail configure` puts them back together.

Ports 25, 465, 587, 993 and 995 answer on the worker Stalwart runs on, so
it sees who's really sending. One thing only Hetzner can do: they block
outgoing mail on new projects until you ask.

Once you have an admin of your own, `mail_recovery_admin: false` drops the
recovery login (then give `uz mail configure` yours in `UZ_MAIL_USER` and
`UZ_MAIL_PASSWORD`). When cert-manager renews the certificate, run the role
again so Stalwart picks it up.

## Your name servers

Your own authoritative DNS, with [PowerDNS](https://www.powerdns.com),
when you'd like your zones to live on your cluster too. You get two name
servers that share nothing: each has its own SQLite database on its own
10Gi Hetzner Cloud Volume, and they never run on the same node, so losing
one leaves the other answering. They're on for every cluster, so a plain
`uz kube sync` (or just this part of it) sets them up:

```bash
uz kube sync -t dns
```

Rather not have them? `dns_enabled: false` at the top level of your
config turns them off everywhere, or under `kube.<context>` for one
cluster.

Like the edge on 80 and 443, port 53 (UDP and TCP) answers on every node
and hands each query to whichever instance is up, wherever it runs. So
your name servers are simply the workers `$INFRA_DOMAIN` already points
at. The volumes are spread over your locations (`dns_locations: [nbg1,
fsn1]` picks them), and `dns_instances: 3` adds one. There's nothing to
open in the hosts' firewalls: like 80 and 443, port 53 is forwarded to the
pods before the daemon's inbound chain sees it.

Then look after your zones with `uz dns`, which makes every change on
every name server:

```bash
uz dns servers                         # where they run and answer
uz dns zone add example.com            # ns1, ns2 on the workers, with glue
uz dns add example.com @ A 192.0.2.10
uz dns add example.com www CNAME @
uz dns add example.com @ MX '10 mail'
uz dns set example.com @ TXT 'v=spf1 mx -all'
uz dns rm example.com www CNAME
uz dns list example.com
```

`zone add` prints the name servers and glue to give your registrar. If a
name server was down while you changed something, `uz dns list` points out
where they disagree, and `uz dns sync --from pdns-1` catches the other one
up (`-C` shows what it would do first).

## Metrics, logs and alerts

A small monitoring stack with no Prometheus server and no UI to look after.
Everything goes through kubectl, which makes it easy for you and for your
agents to ask questions:

```yaml
kube:
  cp-1:
    obs_enabled: true
    obs_alert_mail: you@example.com
```

```bash
uz kube sync -t obs
```

You get node-exporter and kube-state-metrics, VictoriaMetrics to scrape
and keep them (30 days), vmalert with a handful of alerts (nodes, disks,
memory, volumes, crash loops), and VictoriaLogs with a collector on every
node for all container logs (14 days). Metrics and logs each sit on a 10Gi
Hetzner Cloud Volume, in two different locations: metrics in your primary
location, logs in the next one with workers. Losing a whole location costs
you one of them, never both. Want them elsewhere? `obs_metrics_location`
and `obs_logs_location` (e.g. `fsn1`, `hel1`). Only have workers in one
location? Set `obs_logs_location` to it and both live there.

For logs, `uz kube logs` is the easy way in. It shows every container on the
cluster in one stream, including pods that are already gone:

```bash
uz kube logs -f                         # everything, following
uz kube logs -p backend -f              # every backend-* pod
uz kube logs -n shop -e --since 24h     # a namespace's errors of the last day
uz kube logs pods -e --since 24h        # which pods had errors, and how many
uz kube logs timeout -healthz           # words, or any LogsQL filter
```

How busy is the cluster? `uz kube usage` shows CPU, memory, disk and
network per node, per namespace and for the busiest pods, next to what
they request. With `-w` the network shows up as bytes a second:

```bash
uz kube usage                           # the whole cluster
uz kube usage -n shop -t 20             # one namespace, the top 20 pods
uz kube usage -w                        # keep watching
```

To look around in a browser, `uz forward obs` puts vmui (metrics and your
dashboards), the logs UI and vmalert on localhost until you press Ctrl-C:

```bash
uz forward obs      # http://localhost:8428/vmui/, :9428/select/vmui/, :8880/
uz forward          # what else there is to forward, by namespace
```

It works for any namespace, your own apps too (`uz forward shop`), and picks
the same local ports every time, so bookmarks keep working.

Pods on gVisor and services behind the mTLS gate come along as well: those
connections go over `kubectl exec`, so they need the right to exec into the pod
and open nothing on the cluster. Each port is tried first, and one that doesn't
answer is listed with the reason.

With RustFS on the cluster, vmui's Dashboards tab shows dashboards you keep
in code: drop `.json` files in `~/.config/uzcode/kube/<context>/dashboards`
(or wherever `obs_dashboards_dir` says) and run `uz kube sync -t obs`.
A `cluster.json` with nodes, workloads and volumes comes built in. Each file
is checked before it's uploaded, and shows up within a minute. The format is
[vmui's own](https://github.com/VictoriaMetrics/VictoriaMetrics/tree/master/app/vmui/packages/vmui/public/dashboards):

```json
{"title": "Shop", "rows": [{"panels": [
  {"title": "Requests", "width": 6, "expr": ["sum(rate(http_requests_total[5m]))"]}
]}]}
```

Or ask it directly:

```bash
kubectl get --raw '/api/v1/namespaces/obs/services/vmsingle:8428/proxy/api/v1/query?query=up'
kubectl get --raw '/api/v1/namespaces/obs/services/vlsingle:9428/proxy/select/logsql/query?query=_time:5m%20error&limit=20'
```

Your own apps get scraped once their Service (or Pod) has
`prometheus.io/scrape: "true"` and `prometheus.io/port: "<port>"`.
Want firing alerts in your inbox? Set `obs_alert_mail: you@example.com`
next to `mail_host`, and an Alertmanager mails them to you through your own
Stalwart, from an `alerts@` account it makes there by itself: once when an
alert fires, every 12 hours while it does, and once more when it's over.
Firing alerts can also be POSTed to `<obs_alert_webhook>/api/v2/alerts`, the
way Alertmanager would get them. With neither, they're still evaluated and
kept as the `ALERTS` series, but `uz kube sync -t obs` tells you plainly
that nobody would hear of them. Out of the box it scrapes once a minute and
keeps a week of metrics and of logs. More room or time: `obs_metrics_size`,
`obs_logs_size`, `obs_metrics_retention`, `obs_logs_retention`,
`obs_scrape_interval`. Your own
alerts: `obs_alert_groups`, in the Prometheus rules format.

## etcd snapshots, somewhere else

Your control plane's data, kept away from the cluster, so even losing every
controller isn't the end of it. Each controller takes an etcd snapshot every
hour and uploads it to a bucket in UpCloud's object storage, which keeps a
week of them. A snapshot plus your cluster's token opens every Secret, so the
key your controllers hold can only add snapshots: it can't read one or
delete one, and the bucket keeps every version of what's written to it
until its week is up. One command sets it all up: the object storage, a
versioned bucket for the cluster, the controllers' write-only key (in the
Secret k3s reads and your vault), a read key for restores that never
touches the cluster (your vault), a check that the controllers' key really
can't read or delete, and a first snapshot to show it works:

```bash
uz kube snapshot apply     # writes ~/.config/uzcode/kube/<context>/snapshots.yaml first
uz kube snapshot           # what's in the bucket, the newest last
uz kube snapshot now       # one more, right now
uz kube snapshot verify    # restore the newest into a throwaway server
```

`verify` is a fire drill: a fresh server takes the newest snapshot from the
bucket with the read key and your cluster's token, comes up without a kubelet (so nothing in
the snapshot runs twice), shows your namespaces, nodes and Secrets, and is
deleted. With obs on, the `EtcdSnapshotStale` alert fires when the newest
snapshot is over two hours old.

And should you ever lose every controller at once, one command brings the
cluster back:

```bash
uz kube restore --dry-run  # which cluster would come back, and whether it can
uz kube restore            # bring it back
```

It reads the newest snapshot and tells you which cluster that is, what's in
it and how old it is. Then it makes one new controller, puts the snapshot on
it and moves the API's Floating IP there. It's the same cluster on the same
address with the same allow-list, so your kubeconfig works as it is, and the
autoscaler brings back the other controllers and your groups. Nodes that
can't find their way back in three minutes are replaced too.

On a small test cluster (three controllers and a worker), `kubectl` worked
again after two minutes, and every node was back after thirteen.

It needs your [recovery kit](#a-recovery-kit-for-the-day-the-cluster-is-gone) (`uz kube kit`), which
holds the cluster's token and the snapshots' read key, and your passphrase or
the offline key to open it. While any controller is still there it refuses,
since two of the same cluster would fight over your addresses and volumes.
What was written after the snapshot, up to an hour, is lost.

## Your password vault

Keep your passwords on your own cluster, and use them from the Bitwarden apps
you may know already: browser, macOS, Windows, Linux, Android and iOS. It's
[Vaultwarden](https://github.com/dani-garcia/vaultwarden), and nothing goes
through Bitwarden: in each app, pick "self-hosted" when you log in and give it
your address. Your items are encrypted on your device with your master
password, so your cluster only ever holds what it can't read.

Backups come first, so there's no vault without one:

```bash
uz kube vault apply          # a bucket next to your etcd snapshots, and its keys
make -C lib/uz vault-push    # the image that makes the backups, to your registry
```

Then say where it lives and whose it is, and run `uz kube sync -t vaultwarden`
(and `-t waf`, so your firewall knows it):

```yaml
kube:
  core:
    vaultwarden_host: vault.example.com
    vaultwarden_owner: ada@example.com
    vaultwarden_signups: example.com   # only until you've made your account
```

Signing up is closed but for that domain, and each address gets a link by mail
first. Take the line out once you're in; after that people come by invitation.

**Sharing one key, and nothing else.** Your own items stay under your own key.
To share, make an organization, put the item in one of its collections and
invite someone to that collection. Everything in one organization is under one
key that every member has, and the server decides who gets which collection. So
use an organization for each group you'd trust with the whole of it, and
collections to keep things tidy inside.

**Every hour a backup** of the database, the attachments and the key your logins
are signed with goes to the bucket, encrypted to a key your cluster doesn't
have, and stays a week. The cluster can add one, and can't read or delete any:

```bash
uz kube vault                # what's in the bucket, the newest last
uz kube vault now            # one more, right now
uz kube vault verify         # start a throwaway vault on the newest, with podman
uz kube vault key FILE       # the key that opens them, locked with a passphrase
```

Put that last file on a USB stick: without the key, nobody opens a backup, you
included. With obs on, `VaultBackupStale` fires when the newest is over two
hours old.

**When its address doesn't answer,** `uz forward vaultwarden` goes straight to the
vault's pod with your kubeconfig, past your edge and your DNS. Open the
`https://localhost:8080` it prints in a browser and log in as always. The
certificate is one uz makes for localhost, so the browser asks once whether to go
on. For `bw`, set `NODE_EXTRA_CA_CERTS` to the file it names.

## kubectl, with no key lying on your disk

A kubeconfig with an admin certificate is the whole cluster in one file, in every
backup of your laptop too, and k3s can't take a certificate back. `uz kube login`
gives kubectl a token good for 15 minutes instead:

```bash
uz kube login                                # once per machine: adds it, logs you in, tries it
uz kube context add core-login --from core   # a context that logs in this way
uz kube context add core --replace           # or in the old one's place; its certificate goes
uz kube connect HOST                         # by itself: adds this machine, writes such a context
uz kube login --machines                     # who may log in
uz kube login --remove old-laptop            # out within 15 minutes
```

It takes two things together: your login at IAM, and a key this machine made and
keeps in its keyring. Someone in your mailbox has only the first, and someone with
your disk has only the second, locked. The browser opens once, then again only when a
machine wasn't used for 30 days. With nobody at a terminal it never opens: kubectl
says what's missing and stops.

The controllers sign the tokens, so this needs the cluster, IAM and uzcode.ai's API
to be up. Keep a way in for the day they aren't: `uz kube kit access`, just below.

## A recovery kit, for the day the cluster is gone

Your snapshots and backups are safe outside the cluster. The keys to them, and
what a new cluster starts from, live in the cluster and in the vault that runs on
it. So `uz kube kit` keeps them in one more place, which opens with nothing but you:

```bash
uz kube kit keys --offline /media/me/usb/core-kit.key   # once: a window asks for a passphrase
uz kube kit apply                                       # its bucket, and what the cluster never has
uz kube kit access --add old-cluster=FILE               # your admin certificate, and any file you like
uz kube kit pull                                        # the newest kit, beside your config
uz kube kit open                                        # what's in it, by name
```

`access` is your way in when no login works: the kubeconfig of your context with its
admin certificate, sealed with the kit's public keys, so it asks for nothing. `apply`
writes it the first time and leaves it alone after, so it's still there once your
kubeconfig holds no certificate. `uz kube kit open -f kubeconfig:config` prints it.

The autoscaler writes a new kit within a minute of a key changing, and once a day
anyway, with obs's `RecoveryKitStale` telling you if it stops. It's encrypted to two
keys, and either opens it: one is locked with your passphrase, the other is the file
you put on that USB disk. The cluster has neither, so it can write a kit and never
read one.

Keep the passphrase somewhere that isn't your vault, or not only there. Commit
`~/.config/uzcode/kube/<context>/kit` with your config, and the kit is wherever your
config is.

## Your pods' passwords, from the same vault

Change a password in the Bitwarden app, and your pods have it two minutes
later. No command, no file in a repo. `vault-sync` is a small service that looks
at one organization in your vault, `core`, and keeps a Kubernetes Secret for
each item. There's no mapping to write, the names say it:

* a collection is a namespace,
* an item is a Secret, and its fields are the Secret's keys,
* why the Secret is there goes in the item's notes.

When a Secret changes, the Deployments, StatefulSets and DaemonSets that read it
restart. A Secret it didn't make it leaves alone, a deleted item leaves its
Secret where it is, and both show up in the `VaultSyncProblem` alert, with obs
on. While the vault is down your pods keep the Secrets they have.

Say which namespaces take their Secrets from the vault. In any other it isn't
allowed to read one:

```yaml
kube:
  core:
    vault_sync_namespaces: [my-app]
```

It has an account of its own, and so has uz on your machine. In the web vault,
make the organization `core` and invite uz's address to it as an admin. The
rest goes from here, each `join` reading the link the invitation was mailed as:

```bash
make -C lib/vault-sync push                         # its image, to your registry
uz kube sync -t vault_sync                          # its namespace and what it may do
uz kube vault join                                  # uz's account; confirm it in the web vault
uz kube vault invite core vault-sync@example.com
uz kube vault join --sync                           # vault-sync's account
uz kube vault confirm core vault-sync@example.com
uz kube sync -t vault_sync                          # and it runs
```

Hand over the Secrets you have, one by one. Each is put in the vault, read back
and compared before anything counts on it, and nothing restarts:

```bash
uz kube vault take my-app/smtp --reason 'the mail account orders go out from'
uz kube vault items                                 # what's there, by name, never a value
```

Done handing over? `uz kube vault leave core` takes uz's account out again, and
only you and `vault-sync` are left in there. When you make a collection for another
namespace yourself, give `vault-sync` view access to it.

Its login is in the cluster, in a namespace on the controllers, and whoever takes
it reads all of `core`. So keep `core` for what pods use, and what people use in
another organization.

## Moving data to another location

A Hetzner Volume only attaches in its own location (an UpCloud storage in
its zone), so an app on one can't simply follow its group somewhere else.
`uz kube volume move` takes its data there for it, with the app down well
under two minutes:

```bash
uz kube volume                                       # every claim, where it is, what uses it
uz kube volume move forgejo/forgejo-data --to fsn1   # the provider follows from the location
uz kube volume move forgejo/forgejo-data --purge     # later: delete the old volume it kept
```

It makes a new volume in the new place and copies the data there while the
app keeps running, as many passes as it takes for one to be quick. Then it
stops the app, copies what changed (and compares by content whatever
changed while it copied), gives the claim's name to the new volume and starts
the app again. Your Deployment and your chart never notice: the claim has the
same name, class, size and labels as before. At the end it tells you how
long the app was down, and what that went on. Moving Forgejo's 9 GB took
23 seconds of 503s from the outside.

It won't stop an app that can't be stopped for a moment: more than one
writer on the claim, or a pod no Deployment or StatefulSet starts again.
The old volume stays, released, until `--purge`, so going back is one more
move. If a move is cut short anywhere, run the same command again and it
carries on. The autoscaler never moves data by itself: when rotation can't
replace a node because of its volumes, its events name the command to run.

## Your workspaces

A dev box of your own on the cluster: Debian trixie (`lib/base`), your
SSH keys, sudo, and a home that stays. Handy for working close to the
cluster, for heavy builds your laptop would rather skip, or for a coding
agent that needs a place to run.

```bash
make -C lib/base push        # once, to your registry; again for a newer image
uz ws up                     # a workspace called dev, as you, with your ~/.ssh/*.pub
uz ws ssh                    # a shell in it
uz ws ssh -- -L 3000:localhost:3000   # with a port brought home
uz ws settings               # ssh config and VS Code, step by step
uz ws ls
uz ws stop                   # frees the cluster; /home stays
uz ws down dev --purge       # gone, home and all
```

`uz ws` is short for `uz workspace`. There's nothing to open on the
firewall: ssh goes through `kubectl port-forward`, so anyone who can reach
the cluster with kubectl reaches their workspace that way. Add the entry
`uz ws settings` prints to `~/.ssh/config` and VS Code's Remote - SSH
connects to it like to any other machine.

Make it bigger with `uz ws up --cpu 4 --memory 8Gi --size 50Gi` (the size
only counts when the volume is made). One that drives gets 40 GB unless you
say otherwise, so a full build of uzcode fits. `workspace_size`,
`workspace_storage_class` and `workspace_image` under `kube.<context>` set
the defaults.

## Good to know

- DNS lists the ingress nodes, or the workers when the cluster has no
  ingress zone: those run an Envoy each. On a cluster without zones,
  ServiceLB still opens 80 and 443 on every node, control planes included,
  so keep that in mind for the firewall.
- The edge's load balancer listens on the nodes' IPv4 addresses only, so
  `dns.sh` removes AAAA records for the domain.
- The registry runs on one worker at a time, in the volume's location. If
  that worker goes away, it starts on another one there with the same
  images; with a single worker there, it waits for it to come back.
- The edge passes the registry's TLS straight through, and puts no time
  limit on a request to the other roles, so a big push or upload over a
  slow line goes through; Envoy only drops a connection that sits idle.
- Let's Encrypt allows 5 certificates per exact set of names per week; avoid
  rebuilding more often than that.
