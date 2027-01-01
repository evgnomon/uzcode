#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# The host a site answers on, from its HTTPRoute, for the deploy scripts.
#
#   route-host.sh NAMESPACE ROUTE ROLE
#
# Without one it says why: no kubectl here, a cluster that can't be read, a
# route that names no host, or a route that isn't there, which alone means
# `uz kube sync -t ROLE` hasn't run. A uz that deploys goes by that (WP-48).
set -euo pipefail

namespace=$1 route=$2 role=$3

if ! command -v kubectl >/dev/null; then
  echo "there's no kubectl on this machine ($(uname -n)), so it can't deploy; this says nothing about the cluster" >&2
  exit 1
fi
said=$(mktemp)
trap 'rm -f "$said"' EXIT
if host=$(kubectl -n "$namespace" get httproute "$route" -o jsonpath='{.spec.hostnames[0]}' 2>"$said"); then
  if [ -z "$host" ]; then
    echo "$namespace/$route is on the cluster but names no host: run \`uz kube sync -t $role\`, then deploy again" >&2
    exit 1
  fi
  echo "$host"
  exit 0
fi
why=$(<"$said")
case $why in
*NotFound* | *"not found"*)
  echo "$namespace/$route isn't on the cluster yet: run \`uz kube sync -t $role\` once, then deploy again" >&2
  ;;
*)
  echo "this machine ($(uname -n)) can't read the cluster, so it can't deploy; this says nothing about $namespace/$route:" >&2
  echo "$why" >&2
  ;;
esac
exit 1
