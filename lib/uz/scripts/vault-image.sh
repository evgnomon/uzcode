#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# The image of the `backup` containers, the password vault's and the
# databases' (vault/Containerfile).
#
#   vault-image.sh build <dir of the static binaries> <local image> <tag>
#   vault-image.sh push <local image> <tag> [registry host]
#
# push sends it to the cluster's own registry as uzcode-vault:<tag> and
# :latest, logging podman in with the login the cluster keeps in
# registry/registry-auth. Without a registry host it's registry_host from
# the user config (`uz ws registry`).
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)

case $1 in
build)
  binaries=$2 image=$3 tag=$4
  context=$(mktemp -d)
  trap 'rm -rf "$context"' EXIT
  install -m 0755 "$binaries/uz-kube-vault" "$binaries/uz-kube-database" "$context/"
  cp "$here/vault/Containerfile" "$context/Containerfile"
  podman build --network=host -t "$image:$tag" -f "$context/Containerfile" "$context"
  ;;
push)
  image=$2 tag=$3
  registry=${4:-$(uz ws registry)}
  secret() {
    kubectl -n registry get secret registry-auth -o "jsonpath={.data.$1}" | base64 -d
  }
  secret password | podman login "$registry" -u "$(secret username)" --password-stdin
  for t in "$tag" latest; do
    podman tag "$image:$tag" "$registry/uzcode-vault:$t"
    podman push "$registry/uzcode-vault:$t"
  done
  echo "pushed $registry/uzcode-vault:$tag; \`uz kube sync -t vaultwarden,databases\` runs it"
  ;;
*)
  echo "usage: $0 build DIR IMAGE TAG | push IMAGE TAG [REGISTRY]" >&2
  exit 2
  ;;
esac
