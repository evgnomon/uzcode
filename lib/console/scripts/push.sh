#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# Pushes the console image to the cluster's own registry (the `registry`
# role), as <tag> and latest, logging podman in with the login the
# cluster keeps in registry/registry-auth.
#
#   push.sh <local image> <tag> [registry host]
#
# The registry host comes from CONTAINER_REGISTRY (or REGISTRY); without one
# it's the one the registry's HTTPRoute answers on.
set -euo pipefail

image=$1
tag=$2
registry=$("$(dirname "$0")/../../../scripts/registry-host.sh" "${3:-}")
secret() {
  kubectl -n registry get secret registry-auth -o "jsonpath={.data.$1}" | base64 -d
}

secret password | podman login "$registry" -u "$(secret username)" --password-stdin
for t in "$tag" latest; do
  podman tag "$image:$tag" "$registry/uzcode-console:$t"
  podman push "$registry/uzcode-console:$t"
done
