#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

# Attaches what make dist left in dist/ to the release of TAG on the
# Forgejo the workflow runs on, making the release first when there is
# none: its notes are the commits since the v* tag before it. An asset the
# release has already is replaced, so a rerun picks up a fixed build.
# The release workflow runs it with TAG and TOKEN (the job's token) set.
# Run from the repo root.

set -euo pipefail
shopt -s nullglob

: "${TAG:?the tag to release, e.g. v0.4.5}"
: "${TOKEN:?a token that may write the releases of the repository}"
api="${GITHUB_SERVER_URL:?}/api/v1/repos/${GITHUB_REPOSITORY:?}"
auth="Authorization: token $TOKEN"

git rev-parse -q --verify "refs/tags/$TAG" >/dev/null ||
    { echo "$TAG is not a tag: release from a v* tag" >&2; exit 1; }

release=$(curl -fsS -H "$auth" "$api/releases/tags/$TAG" 2>/dev/null || true)
if [[ -z "$release" ]]; then
    prev=$(git describe --tags --match 'v*' --abbrev=0 "$TAG^" 2>/dev/null || true)
    range="$TAG"
    [[ -z "$prev" ]] || range="$prev..$TAG"
    notes=$(git log --no-merges --format='* %s' "$range")
    release=$(jq -n --arg tag "$TAG" --arg notes "$notes" \
            '{tag_name: $tag, name: $tag, body: $notes}' |
        curl -fsS -H "$auth" -H 'Content-Type: application/json' \
            --data-binary @- "$api/releases")
    echo "made the $TAG release"
fi
id=$(jq -r .id <<<"$release")

# Smallest first: uzcoded and uz are on the release before the vm image's
# minute of upload starts.
for file in $(ls -Sr dist/*.deb dist/uzcoded-* dist/uz-*.tar.gz dist/SHA256SUMS); do
    name=$(basename "$file")
    old=$(jq -r --arg name "$name" '.assets[] | select(.name == $name) | .id' <<<"$release")
    [[ -z "$old" ]] || curl -fsS -X DELETE -H "$auth" "$api/releases/$id/assets/$old"
    # The vm image is some 300 MB, and a big upload fails now and then.
    curl -fsS -o /dev/null --retry 3 --retry-all-errors -H "$auth" -F "attachment=@$file" \
        "$api/releases/$id/assets?name=$name"
    echo "attached $name"
done
