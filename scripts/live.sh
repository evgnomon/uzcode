#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# Which version a deploy puts live, and whether it's there. The API and the
# console say theirs at /version, to anyone: {"version":"0.4.15-63-gc03ec057"},
# the release and the commit, as `git describe` has them.
#
#   live.sh version <commit>     the version an image built at it gets
#   live.sh wait <url> <version> waits until <url>/version says <version>
set -euo pipefail

case ${1:-} in
version)
  git describe --tags --match 'v*' --always "$2" | sed 's/^v//'
  ;;
wait)
  url=$2
  version=$3
  # Quiet while it tries: a 502 or two, or the version before, is normal
  # while the ingress moves to the new pods. Only giving up is worth saying.
  for _ in $(seq 30); do
    said=$(curl -fs --max-time 10 "$url/version" || true)
    if [ "$said" = "{\"version\":\"$version\"}" ]; then
      echo "$url is up on $version"
      exit 0
    fi
    sleep 2
  done
  echo "$url/version doesn't say $version but: ${said:-nothing}" >&2
  exit 1
  ;;
*)
  echo "usage: $0 version <commit> | wait <url> <version>" >&2
  exit 2
  ;;
esac
