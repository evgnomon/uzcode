#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# Checks that a new host gets a uzcoded the console's features work with.
# Hosts from the console install uzcoded from the latest release
# (lib/api/src/routes/install-host.sh), so a console that needs more than
# that release can do sends new users to hosts that answer "older than the
# console" (#144). ../uzcoded-version is the oldest uzcoded the console
# needs: raise it with a feature that needs the daemon to learn something,
# and cut a release that has it.
#
#   uzcoded.sh
#
# deploy.sh runs it first and stops when it fails.
set -euo pipefail

cd "$(dirname "$0")/.."

latest=https://git.clusterlean.com/api/v1/repos/uzcode/uzcode/releases/latest
need=$(tr -d '[:space:]' <uzcoded-version)

release=$(curl -fsS --retry 3 "$latest") || {
    echo "can't reach $latest to check which uzcoded new hosts get" >&2
    exit 1
}
tag=$(jq -r .tag_name <<<"$release")
have=${tag#v}

for asset in uzcoded-x86_64 SHA256SUMS; do
    jq -e --arg name "$asset" 'any(.assets[]; .name == $name)' <<<"$release" >/dev/null || {
        echo "the $tag release has no $asset, so new hosts can't install uzcoded; wait for its release workflow or run it again" >&2
        exit 1
    }
done

if [ "$(printf '%s\n%s\n' "$need" "$have" | sort -V | head -n 1)" != "$need" ]; then
    echo "new hosts get uzcoded $have from the $tag release, but the console needs $need (uzcoded-version):" >&2
    echo "tag and push a release with it first, so their workspaces don't answer \"older than the console\"" >&2
    exit 1
fi
echo "new hosts get uzcoded $have ($need or newer needed)"
