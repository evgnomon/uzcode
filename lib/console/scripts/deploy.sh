#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# Ships the console: builds the image at the latest push (origin/master, not
# the working tree), pushes it to the cluster's registry, rolls
# console/console out at it and checks https://<host>/version says it's the one
# that is live.
#
#   deploy.sh [registry host]
#
# Run it from anywhere, with kubectl pointing at the cluster. The registry
# host comes from CONTAINER_REGISTRY (or REGISTRY); without one it's the one
# the registry's Ingress answers on.
set -euo pipefail

cd "$(dirname "$0")/.."

# First, so a machine that can't deploy says so.
host=$(../../scripts/route-host.sh console console console)

# A console whose features new hosts' uzcoded can't do yet isn't shipped.
./scripts/uzcoded.sh

image=localhost/uzcode-console
registry=${1:-${CONTAINER_REGISTRY:-${REGISTRY:-$(kubectl -n registry get ingress registry -o jsonpath='{.spec.rules[0].host}')}}}

git fetch --quiet origin
tag=$(git rev-parse --short '@{u}')

# What gets built is the upstream, so say when it isn't what's here.
ahead=$(git rev-list --count '@{u}..HEAD')
[ "$ahead" = 0 ] || echo "warning: $ahead local commit(s) not pushed are left out; git push first to ship them" >&2
git diff --quiet HEAD -- . || echo "warning: uncommitted changes in lib/console are left out" >&2

live=$(kubectl -n console get deployment console -o jsonpath='{.spec.template.spec.containers[0].image}')
echo "deploying $tag to https://$host (live now: ${live##*:})"

./scripts/k8s.sh image "$image"
./scripts/push.sh "$image" "$tag" "$registry"
./scripts/k8s.sh deploy "$registry"

../../scripts/live.sh wait "https://$host" "$(../../scripts/live.sh version "$tag")" || {
    echo "see kubectl -n console logs deploy/console" >&2
    exit 1
}
