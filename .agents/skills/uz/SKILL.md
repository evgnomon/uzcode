---
name: uz
description: Using the `uz` command line tool of uzcode to run machines and the things on them. Use for virtual machines (`uz vm`, local KVM/QEMU or on Hetzner or UpCloud with --provider), workspaces (`uz ws`), Forgejo Actions runners on the cluster (`uz ci`), port forwards (`uz forward`), the uzcode daemon and k3s on hosts (`uz daemon`, `uz kube`), the WireGuard mesh, firewall and IPsec (`uz net`), DNS records (`uz dns`), S3 buckets (`uz fs`), mail (`uz mail`), secrets, certificates and profiles (`uz secret`, `uz secret cert`, `uz profile`), Debian packages, container images and databases (`uz deb`, `uz image`, `uz db`), configuring this machine (`uz sync`), scaffolding (`uz new`), dated scratch directories, worktrees and graduating them to projects (`uz try`), terminal windows (`uz terminal`), the agent's settings (`uz agent`), the board of work packages and the uz that drive them (`uz work`, `uz --drive`), the cluster's node groups, backups and recovery (`uz kube group`, `snapshot`, `vault`, `kit`, `restore`), the bastion (`uz bastion`) and who may do what (`uz iam`). Triggers include "make a VM", "spin up a server on Hetzner", "ssh into the vm", "snapshot it", "start my workspace", "run our CI on the cluster", "add a runner pool", "add a DNS record", "copy this to the bucket", "set up k3s on these hosts", "open port 443", "read my mail", "sync my machine", "publish the deb", "start a try", "make a worktree to try this", "graduate this try", "what's on the board", "propose a work package", "run a uz that drives", "add a node to the group", "is the cluster backed up", "replace the bastion", "give her the staff role".
---

# uz

`uz` is the one command of uzcode: with no arguments it is the coding agent,
with a command it manages machines and what runs on them. This file is the
map; the details of each command are in `references/` next to it. Read the
one for the command at hand before running it.

- `references/vm.md`: `uz vm`, local VMs (sudo, ssh, virtiofs mounts,
  snapshots, forks) and cloud VMs with `--provider` (options, quirks,
  credentials).
- `references/ws.md`: `uz ws` workspaces on the cluster, and `uz forward`.
- `references/ci.md`: `uz ci`, Forgejo Actions jobs in throwaway pods on the
  cluster, and its runner pools.
- `references/cluster.md`: `uz daemon` (install, reload, register) and
  `uz kube` (enable, connect, replace, remove, sync, logs, usage, node
  groups, volumes, egress, what's exposed).
- `references/recovery.md`: `uz kube snapshot`, `vault`, `kit`, `restore`,
  and `uz bastion`: the backups, and getting the cluster or the bastion back.
- `references/work.md`: `uz work`, the board of work packages, and
  `uz --drive`, the uz that work through it.
- `references/iam.md`: `uz iam` accounts, roles and groups.
- `references/net.md`: `uz net mesh`, `firewall`, `ipsec`, `dig`.
- `references/dns.md`: `uz dns` zones and records.
- `references/fs.md`: `uz fs` buckets and objects.
- `references/mail.md`: `uz mail` reading, sending, and the mail server.
- `references/secret.md`: `uz secret`, `uz secret cert`, `uz profile`.
- `references/packages.md`: `uz deb`, `uz image`, `uz db`.
- `references/machine.md`: `uz sync`, `uz new`, `uz terminal`.
- `references/try.md`: `uz try` and the `try` function: scratch
  directories, clones, worktrees, the picker, graduating a try to a project.
- `references/agent.md`: `uz agent`.

The installed help is the source of truth when it and a reference disagree:
`uz -h`, `uz <command> -h`, `uz <command> <sub> -h`.

## Things that hold everywhere

- Flags: the command line wins over `UZ_<FLAG>` in the environment, which
  wins over `uz:` in `~/.config/uzcode/config.yaml`.
- Commands that talk to the cluster (`ws`, `ci`, `forward`, `kube`, `dns`, `fs`,
  `mail` server commands) take `--context NAME` or `UZ_KUBE_CONTEXT`;
  without it, the current kubeconfig context.
- HOST arguments (`daemon`, `kube`, `net firewall`) are an inventory name or
  any ssh destination, including the aliases `uz vm` and `uz ws` write.
- Credentials come from the environment, else from the secret stores: the
  password vault first when `secrets_vault` is set, then the file. Some are
  in the store of the repository you run in (`uz secret get -r`), so `cd` to
  the right one.
- Local VMs, `uz secret cert trust` and `uz sync`'s root tasks need sudo: use
  `sudo -n`, and if it wants a password, give the user the command.

## Careful

- `-h` or `--help` anywhere on a command line only prints help and never
  runs the command, at every level (`uz vm remove -h`, `uz kube enable -h`,
  `uz deb publish -h`). If one ever does something else, the uz on PATH is
  older than this skill: stop and tell the user.
- Things that keep running need `background: true`: `uz forward`,
  `uz kube logs -f`, `uz kube usage -w`, `uz agent serve`, `api`, `mcp`.
- Things that open an editor, a picker or ask on the terminal can't run from
  the agent: `uz secret edit`, `uz secret encrypt`/`decrypt`/`backup` with a
  password, `uz mail view` without `-n` or ids, `uz mail send` without a
  body and `-y`, `uz agent login`, `uz work login` and `uz iam login` (a
  browser and a passkey), `uz work approve` without `--sha`, `uz kube kit
  keys`/`open` and `uz kube vault key` (a passphrase), `uz image run`, the `try` picker
  (`try`, `try <query>`; `eval "$(uz try . <name>)"` works). Pass what makes them
  non-interactive, or give the command to the user.
- Look before you change, where there is a way: `uz sync -C`,
  `uz kube sync -C`, `uz dns sync -C`, `uz mail configure -C`,
  `uz db migrate --dry-run`, `uz dns soa -C`, `uz kube group check`,
  `uz kube group verify --dry-run`, `uz kube volume move ... --dry-run`,
  `uz kube restore --dry-run`, `uz bastion replace check`,
  `uz work draft --dry-run`.
- `ask: true` for anything that costs money, deletes or can lock you out:
  cloud `vm create`/`remove`, `vm remove`, `ws down --purge`, `ci down`, `ci disable`, `kube remove`,
  `replace`, `disable --purge`, `unlock`, `restore`, `kube group apply`/`add`/
  `remove`/`rotate`/`verify`, `kube volume move`, `bastion replace`,
  `iam grant`/`revoke`, `dns zone rm`/`rm`/`sync --prune`/`glue --apply`/`delegate --apply`, `fs rm`,
  `fs rb`, `mail account rm`, `mail send`, `net firewall enable`,
  `deb publish`, `db pg kickstart --force`.
- Approving, accepting and answering work packages are the user's calls: run
  `uz work approve`, `accept` or `answer` only when they said so.
- Never echo a secret's value back unless the user asked for it.
