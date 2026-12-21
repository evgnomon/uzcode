<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# base

A comfy Debian trixie dev box in a container, the one `uz workspace` (or
`uz ws`) runs for you on your cluster. You SSH in as yourself, the same
login name and uid you have on your laptop, sudo needs no password, and the usual suspects are already there: git, build-essential,
python3, curl, jq, ripgrep, tmux, vim and friends. VS Code's Remote - SSH
works out of the box. mise is there for your tools, and uz comes with it:
the latest release, installed through mise for every user, so `uz` just
works in the workspace. `forgejo-runner` is there too, so a workspace can run
your Forgejo Actions: `forgejo-runner register` with a token from your
Forgejo, then `forgejo-runner daemon`.

```sh
uz ws up          # your workspace, as you, with the keys in ~/.ssh/*.pub
uz ws ssh         # and you're in
uz ws settings    # ssh config and VS Code, step by step
```

`/home` is the workspace's own volume, so your clones, dotfiles and
`~/.cargo` stay when you stop it, start it again or move to a newer image.
The SSH host keys live there too, so ssh never asks you to trust it twice.

## Build and push

```sh
make image                        # localhost/uzcode-base:<commit>
make push                         # to registry_host (uz ws registry), as <commit> and latest
make push REGISTRY=registry.example.com
```

`uz ws up` uses `<registry_host>/uzcode-base:latest` when your config has a
`registry_host`, so after a push `uz ws up` again picks up the new image.
No registry of your own? Then it's the released one,
`git.clusterlean.com/uzcode/uzcode-base:latest`, which anyone can pull
without a login; it's also what a host you get from uzcode.ai runs its first
workspace on.

```sh
make release                      # build on the newest v* tag's uz, push as <version> and latest
```

`make release` waits for the tag's release to have its uz on it, builds,
and pushes to the uzcode org's registry on git.clusterlean.com, with your
`fj` token (or `FORGEJO_TOKEN`, with `write:package`).
Another image of your own? `uz ws up --image ...` or `workspace_image` in
your config; anything with sshd on port 22 that starts the way
`entrypoint.sh` does will do.

## The build image

`uzcode-build` is this image with everything a uzcode CI job would
otherwise install first: the Rust toolchain `rust-toolchain.toml` names
(with the musl targets), musl-tools and the C libraries the crates link
against, sccache, uv, pnpm and Go. The build and release workflows run on
it (the `build` label of the `uzcode` pool), so a job goes straight to
compiling, and `scripts/ci_dist_setup.sh` only adds what's newer than the
image.

```sh
make build-image                  # localhost/uzcode-build:<commit>, on a fresh base
make build-push                   # to registry_host, as <commit> and latest
```

Pair it with the pool's compile cache, `uz ci up uzcode --cache true`:
the jobs get sccache's settings and a key to the pool's own corner of the
cluster's RustFS, and each job picks up what the last one compiled.

## What's inside

* `Containerfile`: the packages, `forgejo-runner`, mise and uz; no users.
* `mise.toml`: `/etc/mise/config.toml`, the tools installed system-wide in
  `/usr/local/share/mise` when the image is built: uz, from its release's
  `uz-ARCH-linux.tar.gz`. `make image` takes the newest `v*` tag;
  `UZ_VERSION=0.4.3` picks another.
* `mise.sh`: puts mise's shims on `PATH` for login shells.
* `entrypoint.sh`: makes the user from `UZCODE_USER` and `UZCODE_UID`
  (`uz ws up` sets them to you, `--user` to someone else) with sudo, fills
  its home from `/etc/skel` on a new volume, makes
  the host keys once, puts the keys from `/etc/uzcode/authorized_keys`
  where sshd reads them, and runs sshd.
* `sshd_config`: keys only, no root; the entrypoint lets in only that user.
