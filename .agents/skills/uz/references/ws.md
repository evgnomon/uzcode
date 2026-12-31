# uz ws (workspaces) and uz forward

## uz ws

`uz ws` (short for `uz workspace`) is a dev container of your own on the
cluster: Debian trixie (the `lib/base` image), you as the user with the same
login name and uid as on this machine, sudo, your `~/.ssh/*.pub` keys, and a
home on a volume of its own that survives stop, start and new images. Each is
a Deployment `ws-<name>` in the `workspace` namespace. Nothing is exposed:
SSH goes through `kubectl port-forward`, so it only needs kubectl to reach
the cluster. Every command takes `--context NAME` (or `UZ_KUBE_CONTEXT`) for
another cluster than the current one.

```bash
uz ws up                                   # workspace "dev", as you, with your keys
uz ws up ada --cpu 4 --memory 8Gi --size 50Gi
uz ws up dev --image registry.example.com/me/base:latest
uz ws up dev --key ~/.ssh/other.pub        # let in another key (repeatable)
uz ws up dev --user ada                    # another login name than $USER
uz ws up dev-1 --drive                     # runs `uz --drive`: takes work packages (see work.md)
uz ws ls                                   # the workspaces and whether they run
uz ws registry                             # registry_host, where `up` pulls and lib/base pushes
uz ws ssh                                  # a shell in dev
uz ws ssh ada -- make test                 # a command, after --
uz ws ssh -- -L 3000:localhost:3000        # with a port brought home
uz ws settings                             # how to reach it with ssh and VS Code
uz ws settings --ssh-config                # only the ~/.ssh/config entry
uz ws check                                # prove the workspaces reach no node
uz ws stop                                 # stop it; /home stays
uz ws start
uz ws down dev                             # remove it, keep the home volume
uz ws down dev --purge                     # remove it with its home
```

The name defaults to `dev` everywhere except `down`, which wants it spelled
out. `up` makes the workspace, or updates it (image, keys, resources) and
starts it again; `--size` and `--class` only count when the home volume is
first made. Defaults for `--image`, `--size` and `--class` come from
`workspace_image`, `workspace_size` and `workspace_storage_class` in the user
config; `-e KEY=VALUE` sets one for this run.

`up` writes `~/.ssh/config.d/uz-ws-<name>.conf`, so `ssh <name>` (or
`ssh uz-ws-<name>`) works, as long as `~/.ssh/config` has
`Include config.d/*`; `uz ws settings` says what to add if it hasn't. From
the agent, run things there with `ssh dev 'command'` or
`uz ws ssh dev -- command`.

`down --purge` deletes everything in the home: always `ask: true`.

A workspace is untrusted (ADR-0001): it runs on the `workspace` zone's nodes
when there are any, in a user namespace (root there is not root on the
node), with no service account token, under Pod Security `baseline`. The
`workspaces` NetworkPolicy lets it out to DNS, the internet and the edge's
80, 443 (and `forgejo_ssh_port`) only: no node, no other namespace, not
169.254.169.254. `up` and `uz kube sync` (task `workspace/policy`) write it
from the nodes the cluster has, so after adding a node run either. A
workspace made before this keeps its old pod until its next `up`. One made
with `--drive` also reaches the controllers' API (6443), and works on the
cluster if the Secret `workspace/drive` has a kubeconfig.

`uz ws check` proves it: a probe pod on each workspace node (the
workspaces' own image, same walls) tries every node's ports, the NodePorts,
the metadata address and the cluster's Services and expects them closed,
and the internet and the edge open; and every pod in `workspace` is checked
for a token, host access and the NetworkPolicy. It takes about 25 seconds
and fails with what got through. `uz kube sync -C -t isolation` runs the
same, and probes the nodes from this machine too.

A shell from the browser: once the cluster's controllers call home
(`uz daemon register`) with a uzcoded that has the `relay` module, the
console's Workspaces page (https://uzcode.ai/workspaces) lists every
workspace with a Shell button, logged in as its user. The daemon calls out
to the API and the shell rides that socket, so nothing is exposed. A host
that says it "isn't connected for shells" wants `uz daemon install HOST`.

## uz forward

The cluster's Services on localhost, all of a namespace at once. It keeps
running, so start it with `background: true` and stop it with job_kill.

```bash
uz forward                     # the namespaces with something to forward
uz forward obs                 # metrics, logs and alerts: vmui and friends
uz forward obs rustfs          # more than one namespace
uz forward obs/vmsingle        # one Service
uz forward rustfs/rustfs:9001  # one port of it, the RustFS console
uz forward myapp               # your own apps, the same way
uz forward ws                  # what listens in your workspaces, as it comes and goes
uz forward ws/dev:3000         # one port of workspace dev, listening yet or not
```

Read its output for the local addresses it picked and give them to the user.
