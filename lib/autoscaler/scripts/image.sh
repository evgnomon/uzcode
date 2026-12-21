#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# Ships the autoscaler from the latest push (the branch's upstream, not the
# working tree):
#
#   image.sh build  <local image>   builds it as <image>:<commit>
#   image.sh push   <local image>   pushes it to the cluster's registry as
#                                   <commit> and latest
#   image.sh deploy <local image>   rolls uz-autoscaler/uz-autoscaler (a
#                                   DaemonSet) out at <commit> and waits
#
# The registry host comes from CONTAINER_REGISTRY (or REGISTRY); the login,
# from the cluster's registry/registry-auth. The DaemonSet is made by
# `uz kube sync -t autoscaler`, once the groups are delivered.
set -euo pipefail

cd "$(dirname "$0")/../../.."

step=${1:?usage: image.sh build|push|deploy <local image>}
image=${2:-localhost/uzcode-autoscaler}
registry=${CONTAINER_REGISTRY:-${REGISTRY:?set CONTAINER_REGISTRY to the cluster registry host}}
name=uzcode-autoscaler

git fetch --quiet origin
tag=$(git rev-parse --short '@{u}')

case $step in
build)
  ahead=$(git rev-list --count '@{u}..HEAD')
  [ "$ahead" = 0 ] || echo "warning: $ahead local commit(s) not pushed are left out; git push first to ship them" >&2
  src=$(mktemp -d)
  trap 'rm -rf "$src"' EXIT
  git archive "$tag" -- Cargo.toml Cargo.lock rust-toolchain.toml lib | tar -x -C "$src"
  podman build --network=host --build-arg PROFILE="${PROFILE:-release}" \
    -t "$image:$tag" -f "$src/lib/autoscaler/Containerfile" "$src"
  ;;
push)
  secret() {
    kubectl -n registry get secret registry-auth -o "jsonpath={.data.$1}" | base64 -d
  }
  secret password | podman login "$registry" -u "$(secret username)" --password-stdin
  for t in "$tag" latest; do
    podman tag "$image:$tag" "$registry/$name:$t"
    podman push "$registry/$name:$t"
  done
  ;;
deploy)
  kubectl -n uz-autoscaler set image daemonset/uz-autoscaler "autoscaler=$registry/$name:$tag"
  kubectl -n uz-autoscaler rollout status daemonset/uz-autoscaler --timeout=5m
  ;;
*)
  echo "usage: $0 build|push|deploy <local image>" >&2
  exit 2
  ;;
esac
