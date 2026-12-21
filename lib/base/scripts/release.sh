#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# Publishes the workspace image where anyone can pull it: the uzcode org's
# container registry on git.clusterlean.com, as uzcode-base:<version> and
# uzcode-base:latest. It's the image a workspace runs when its cluster has
# no registry of its own (workspace_spec::DEFAULT_IMAGE), so a new user's
# host from the console pulls it anonymously (#147).
#
#   release.sh wait <version>                  # until v<version> has uz on it
#   release.sh push <local image> <tag> <version>
#
# The image has the uz of release v<version> in it (mise installs it from
# the release's uz-x86_64-linux.tar.gz), so make release builds it only
# once that release's workflow has attached it.
#
# push logs podman in with FORGEJO_TOKEN, else fj's token for the host; the
# token needs write:package, and its user a seat in the uzcode org.
set -euo pipefail

host=${FORGEJO_HOST:-git.clusterlean.com}
owner=${FORGEJO_OWNER:-uzcode}
name=uzcode-base
api="https://$host/api/v1"

wait_for_uz() {
    local version=$1 asset=uz-x86_64-linux.tar.gz
    for _ in $(seq 60); do
        curl -fsS "$api/repos/$owner/uzcode/releases/tags/v$version" 2>/dev/null |
            jq -e --arg a "$asset" 'any(.assets[]; .name == $a)' >/dev/null && return
        echo "waiting for $asset on the v$version release"
        sleep 30
    done
    echo "the v$version release has no $asset after 30 minutes; run its release workflow again" >&2
    exit 1
}

push() {
    local image=$1 tag=$2 version=$3 token user t
    token=${FORGEJO_TOKEN:-$(jq -r --arg h "$host" '.hosts[$h].token // empty' \
        "${XDG_DATA_HOME:-$HOME/.local/share}/forgejo-cli/keys.json" 2>/dev/null || true)}
    [[ -n "$token" ]] || { echo "no token for $host: set FORGEJO_TOKEN (write:package)" >&2; exit 1; }
    user=$(curl -fsS -H "Authorization: token $token" "$api/user" | jq -r .login)

    podman login "$host" -u "$user" --password-stdin <<<"$token"
    for t in "$version" latest; do
        podman tag "$image:$tag" "$host/$owner/$name:$t"
        podman push "$host/$owner/$name:$t"
    done
    # Listed on the repository's packages page; already linked is fine.
    curl -fsS -o /dev/null -X POST -H "Authorization: token $token" \
        "$api/packages/$owner/container/$name/-/link/uzcode" 2>/dev/null || true
    echo "anyone can pull $host/$owner/$name:$version (and :latest)"
}

case ${1:-} in
    wait) wait_for_uz "$2" ;;
    push) push "$2" "$3" "$4" ;;
    *) echo "usage: release.sh wait VERSION | push IMAGE TAG VERSION" >&2; exit 2 ;;
esac
