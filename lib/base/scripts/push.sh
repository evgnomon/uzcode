#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# Pushes an image to the cluster's own registry (the `registry` role), as
# <name>:<tag> and <name>:latest, logging podman in with the login the
# cluster keeps in registry/registry-auth.
#
#   push.sh <local image> <tag> <name> [registry host]
#
# Without a registry host it's registry_host from the user config, the one
# `uz ws up` pulls from (`uz ws registry`).
set -euo pipefail

image=$1
tag=$2
name=$3
registry=${4:-$(uz ws registry)}
secret() {
  kubectl -n registry get secret registry-auth -o "jsonpath={.data.$1}" | base64 -d
}

secret password | podman login "$registry" -u "$(secret username)" --password-stdin
for t in "$tag" latest; do
  podman tag "$image:$tag" "$registry/$name:$t"
  podman push "$registry/$name:$t"
done
