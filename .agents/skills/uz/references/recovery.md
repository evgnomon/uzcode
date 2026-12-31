# Backups and recovery: uz kube snapshot, vault, kit, restore, and uz bastion

Every command takes `--context NAME` or `UZ_KUBE_CONTEXT`.

## etcd's snapshots

Every hour from each controller to a bucket outside the cluster, a week kept.

```bash
uz kube snapshot                         # the snapshots, the newest last; works without the cluster
uz kube snapshot now                     # take one now
uz kube snapshot verify                  # restore the newest into a throwaway server (costs a little)
uz kube snapshot apply                   # make the bucket and its keys, deliver them, take one
uz kube snapshot save                    # the cluster's keys back into the vault
```

## The password vault

Vaultwarden on the cluster (`vaultwarden_host`, `uz kube sync -t
vaultwarden`), backed up every hour to a bucket of its own, encrypted to a
key the cluster doesn't have.

```bash
uz kube vault                            # the backups, the newest last
uz kube vault now
uz kube vault verify                     # start a throwaway vault here on the newest, with podman
uz kube vault apply                      # the bucket and the keys
uz kube vault items                      # what's in the organizations, by name, never a value
uz kube vault take my-app/smtp --reason 'the mail account orders go out from'
                                         # hand a Secret over: kept by vault-sync from then on
uz kube vault set -h                     # change one field of an item: the value on stdin
uz kube vault invite | confirm | join | leave   # who is in an organization
```

`vault-sync` brings the items of the organization `core` to the cluster as
Secrets, so change a secret there and not with `kubectl`. The secrets uz
itself works with are in another organization: see `secret.md`.

`uz kube vault key FILE` writes the private key that opens the backups,
locked with a passphrase it asks for: give it to the user.

## The recovery kit

What brings the cluster back when it is gone, kept outside it and opened by
the user only.

```bash
uz kube kit pull                         # the newest kit, beside the user config, and its age
uz kube kit apply                        # the bucket, and what the cluster writes the kit with
uz kube kit keys --offline FILE          # the two keys that open it, once: for the user
uz kube kit open [--key FILE]            # what's in it, by name; asks for the passphrase
uz kube kit open -f PART:FIELD           # prints a secret: only when the user asked
```

## Every controller gone

```bash
uz kube restore --dry-run                # which cluster would come back, and whether it can
uz kube restore [--key FILE] [--snapshot NAME] [--location LOCATION] [--no-wait]
```

It makes one new controller from the newest snapshot, on the same API
address, and the autoscaler brings back the rest. It needs the kit and the
passphrase or offline key. While any controller is still there it refuses;
don't work around that. What was written after the snapshot is lost. Always
`--dry-run` first, then `ask: true`.

With one controller dead and the others up, this is the wrong tool: its group
replaces it (`uz kube group`, in `cluster.md`).

## uz bastion

The bastion's keys and settings, and a new bastion on the same address.

```bash
uz bastion apply                         # the keys and settings, to the cluster (`uz kube group apply` runs it)
uz bastion save                          # back from the cluster into the vault
uz bastion save --from-host [HOST...]    # its SSH host keys, once, for one made by hand
uz bastion replace check                 # could it be replaced? touches nothing
uz bastion replace                       # a new one on the same address, without the cluster
uz bastion replace back                  # the old one after all
uz bastion replace remove-old            # a day later: the old server goes for good
```

`replace` cuts the way to the cluster while it runs: `check` first, then
`ask: true`. `uz bastion bundle` prints private keys: pipe it, never show it.
With the vault gone too, the bundle comes from the kit:

```bash
uz kube kit open -f uz-autoscaler/bastion-keys:bastion.toml |
  uz bastion replace --context core --bastion-bundle -
```
