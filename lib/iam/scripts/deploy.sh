#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# Ships iam.clusterlean.com: builds the image at the latest push (the
# upstream, not the working tree), pushes it to the cluster's registry as
# <sha> and latest, rolls iam/iam out at it and checks https://<host>/health
# answers.
#
#   deploy.sh [push | rollout] [registry host]
#
# `push` only builds and pushes, `rollout` only points iam/iam at the latest
# push; with neither it does both. iam/iam is made by `uz kube sync -t iam`,
# which a new cluster needs once, after the first push. The registry host
# comes from CONTAINER_REGISTRY (or REGISTRY); without one it's the one the
# registry's Ingress answers on.
set -euo pipefail

cd "$(dirname "$0")/../../.."

step=all
case ${1:-} in push | rollout) step=$1 && shift ;; esac
image=localhost/uzcode-iam
registry=${1:-${CONTAINER_REGISTRY:-${REGISTRY:-$(kubectl -n registry get ingress registry -o jsonpath='{.spec.rules[0].host}')}}}

git fetch --quiet origin
tag=$(git rev-parse --short '@{u}')

push() {
  ahead=$(git rev-list --count '@{u}..HEAD')
  [ "$ahead" = 0 ] || echo "warning: $ahead local commit(s) not pushed are left out; git push first to ship them" >&2
  git diff --quiet HEAD -- lib/iam Cargo.lock || echo "warning: uncommitted changes in lib/iam are left out" >&2

  src=$(mktemp -d)
  trap 'rm -rf "$src"' EXIT
  git archive "$tag" -- Cargo.toml Cargo.lock rust-toolchain.toml lib | tar -x -C "$src"
  podman build --network=host --build-arg PROFILE=release -t "$image:$tag" -f "$src/lib/iam/Containerfile" "$src"

  secret() {
    kubectl -n registry get secret registry-auth -o "jsonpath={.data.$1}" | base64 -d
  }
  secret password | podman login "$registry" -u "$(secret username)" --password-stdin
  for t in "$tag" latest; do
    podman tag "$image:$tag" "$registry/uzcode-iam:$t"
    podman push "$registry/uzcode-iam:$t"
  done
}

rollout() {
  if ! host=$(kubectl -n iam get httproute iam -o jsonpath='{.spec.hostnames[0]}' 2>/dev/null); then
    echo "iam/iam isn't on the cluster yet: run \`uz kube sync -t iam\` once, then deploy again" >&2
    exit 1
  fi
  live=$(kubectl -n iam get statefulset iam -o jsonpath='{.spec.template.spec.containers[0].image}')
  echo "rolling IAM out at $tag on https://$host (live now: ${live##*:})"
  kubectl -n iam set image statefulset/iam "iam=$registry/uzcode-iam:$tag"
  kubectl -n iam rollout status statefulset/iam --timeout=10m
  for _ in $(seq 30); do
    if curl -fs -o /dev/null "https://$host/health"; then
      echo "https://$host is up on $tag"
      return
    fi
    sleep 2
  done
  curl -fsS -o /dev/null "https://$host/health" || true
  echo "https://$host/health doesn't answer; see kubectl -n iam logs statefulset/iam" >&2
  exit 1
}

case $step in
push) push ;;
rollout) rollout ;;
all)
  push
  rollout
  ;;
esac
