# uz ci (Forgejo Actions on the cluster)

`uz ci` runs the Forgejo Actions jobs of your organizations and
repositories on your own cluster, one throwaway pod per job. A small
controller (`uz-ci serve`, a Deployment in `ci-system`) asks Forgejo for the
jobs waiting in each pool's scope, registers an ephemeral runner for each
(Forgejo 15 and up), and starts a pod in `ci` that runs
`forgejo-runner one-job --handle <job>` for exactly that job. The pod, its
token and its runner go once the job is done. Every command takes
`--context NAME` (or `UZ_KUBE_CONTEXT`).

```bash
make -C lib/uz ci-push            # build the controller's image, push it to registry_host
uz ci enable                      # namespaces, policies, the uz-ci account's token, the controller
uz ci up uzcode                   # a pool for the uzcode organization's jobs
uz ci up ci-test --scope uzcode/ci-test --label debian=debian:trixie --max 1
uz ci up uzcode --max 4 --cpu 2 --memory 4Gi --timeout 90m
uz ci ls                          # the pools, and the jobs running now
uz ci logs 301 -f                 # follow job 301's runner (a job id or its pod)
uz ci check                       # prove the jobs reach no node
uz ci down ci-test                # remove a pool, its jobs and its runners
uz ci apply                       # deliver the pools from the user config
uz ci save                        # take in the pools the cluster has
uz ci disable                     # remove the controller, jobs and runners; keep the token
uz ci disable --purge             # and the token, the uz-ci account and ci-system
```

- Pools live in the user config first, `~/.config/uzcode/kube/<context>/ci.yaml`:
  `up`, `down` and `save` write it, `up`, `down`, `apply` and `enable` deliver
  it to the `ci-system/ci-pools` ConfigMap, which the controller reads every
  five seconds.
- A pool has a scope (`ORG` or `OWNER/REPO`, default the pool's name), labels
  (`--label NAME=IMAGE`, repeatable, default `debian=<registry_host>/uzcode-base:latest`),
  `--max` jobs at once (default 2), `--cpu`, `--memory` and `--timeout`
  (default 3h). `up` on an existing pool changes only what it is given.
  Every flag also works as `UZ_<FLAG>` or under `uz:` in `config.yaml`.
- A workflow picks the image with `runs-on: <label>`. Steps run in the pod
  itself (the runner's `host` mode), as root in a user namespace of its own.
  The runner and a CA bundle are copied in from the controller's image, so
  any image with a shell works; JavaScript actions (`actions/checkout`) need
  `node`, which `uzcode-base` has.
- The controller acts as the Forgejo account `uz-ci`, a site admin that
  `enable` makes once, with a token (`write:organization,write:repository`)
  kept in `ci-system/forgejo-token`. Its service account may only make, read
  and delete pods and secrets in `ci`, and read its pools.
- Job pods are untrusted (ADR-0001): on the `ci` zone's nodes, no service
  account token, `hostUsers: false`, Pod Security `baseline`, and the
  `ci-jobs` NetworkPolicy (the workspaces' one): DNS, the internet and the
  edge only. `uz kube sync` (task `ci/policy`) keeps it in step with the
  nodes.
- `uz ci check` (and `uz kube sync -C -t isolation`) probes every node, the
  metadata address and the Services from each ci node in a pool's image,
  and audits the job pods.
- A runner that fails before its job starts is tried again after 30s,
  doubling up to 15 minutes; the controller's log (`kubectl -n ci-system
  logs deploy/uz-ci`) shows the runner's last lines. Jobs whose pods are
  gone keep their logs in Forgejo.
- A runner reports to Forgejo every 5 seconds, so a live log is that far behind.
- GitHub's workflows (`.github/workflows`) stay on GitHub; `uz ci` serves
  Forgejo only. Image builds without privileged mode (rootless BuildKit)
  aren't there yet.

`ask: true` for `uz ci down` and `uz ci disable`, and always for
`disable --purge`.
