#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# The host of the cluster's own registry, for the deploy scripts.
#
#   registry-host.sh [HOST]
#
# A host given by hand wins: HOST, then CONTAINER_REGISTRY, then REGISTRY.
# Without one it's the name the registry's HTTPRoute answers on, and when
# there's none either it says why and fails.
set -euo pipefail

given=${1:-${CONTAINER_REGISTRY:-${REGISTRY:-}}}
if [ -n "$given" ]; then
  echo "$given"
  exit 0
fi
exec "$(dirname "$0")/route-host.sh" registry registry registry
