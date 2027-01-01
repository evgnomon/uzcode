#!/usr/bin/env bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# The browser tests on the console, which it builds first, each in headless
# Chromium on a fresh profile:
#
#   e2e.sh [mock|journey]   (both, by default)
#
# mock:    the pages against test/e2e/mock_api.py, split panes,
#          workspace power, admin shell, the work packages board, their documents, and the
#          services link, the account page and IAM's membership page without
#          a price of their own. A second console has no links set, and a
#          third has a forge, a repository and a privacy notice of its own.
# journey: a new user's whole journey (test/e2e/journey.py) against the
#          real API and IAM built from this checkout, on a Postgres of their
#          own in podman, with IAM's mail going to its log;
#          test/e2e/fake_host.py is the host, and test/e2e/fake_cloud.py is
#          Hetzner.
#          E2E_HOST=real has a real host instead: uzcoded built from this
#          checkout on a Debian with systemd in a rootful podman container
#          (test/e2e/real_host/), which brings up k3s and runs the
#          workspaces itself; it takes minutes. E2E_KEEP_HOST=1 leaves the
#          container for a look.
#
# Any number of runs go side by side on one machine, from one checkout or
# several: each takes a slot, with ports, a database and a directory no other
# run has (take_slot). Everything a run starts is stopped again, pass or fail;
# when the run itself is killed, all of it dies with it, and what's left on
# disk goes when the next run takes the slot.
set -euo pipefail
cd "$(dirname "$0")/.."

db=""
host=""
tmp=""
ports=0
read -ra host_podman <<<"${E2E_PODMAN:-sudo -n podman}"
cleanup() {
    {
        pkill -KILL -P $$
        wait
    } 2>/dev/null || true
    [ -z "$db" ] || podman rm -f -t 0 "$db" >/dev/null 2>&1 || true
    [ -z "$host" ] || [ -n "${E2E_KEEP_HOST:-}" ] || "${host_podman[@]}" rm -f -t 0 -v "$host" >/dev/null 2>&1 || true
    # A browser whose test was killed just now may still be writing.
    [ -z "$tmp" ] || rm -rf "$tmp" 2>/dev/null || { sleep 1 && rm -rf "$tmp"; } || true
}
trap cleanup EXIT

# take_slot: the first slot no run holds, for as long as this one lives: the
# kernel lets go of its lock with this process, however it ends, so a run
# that was cut off holds nobody up. The lock is on fd 9, which nothing this
# script starts may keep open. Slot N has ten ports from 21000 + 10 N, below
# the ones the kernel hands out by itself; one with a port in use is passed
# over.
take_slot() {
    local slots="/tmp/uz-console-e2e-$UID" slot base
    mkdir -p -m 700 "$slots"
    for slot in $(seq 0 99); do
        base=$((21000 + slot * 10))
        exec 9>"$slots/$slot.lock"
        if flock -n 9 && [ -z "$(ss -ltnH "sport >= :$base and sport <= :$((base + 9))")" ]; then
            tmp="$slots/$slot"
            db="uz-console-e2e-$UID-$slot"
            # What a run that was cut off left here.
            rm -rf "$tmp"
            podman rm -f -t 0 "$db" >/dev/null 2>&1 9>&- || true
            mkdir "$tmp"
            ports=$base
            return
        fi
        exec 9>&-
    done
    echo "e2e: no free slot in $slots" >&2
    return 1
}

# with_us COMMAND...: becomes it, and has the kernel kill it when this script
# is gone.
with_us() { exec setpriv --pdeathsig KILL "$@"; }

# start COMMAND...: in the background, until this script ends.
start() {
    with_us "$@" &
}

# walk TEST: one of the tests in test/e2e, its temporary files in the slot.
walk() { (with_us env TMPDIR="$tmp" python3 "test/e2e/$1.py"); }

# build: the console, and a copy of it that stays as it is when another run
# builds in this checkout; one at a time does.
build() {
    exec 8<.
    flock 8
    make -s build 8<&-
    mkdir "$tmp/console"
    cp -r dist package.json "$tmp/console/"
    ln -s "$PWD/node_modules" "$tmp/console/node_modules"
    exec 8<&-
}

# console PORT API_URL [NAME=VALUE...]: serves that copy.
console() {
    local port=$1 api=$2
    shift 2
    start env API_URL="$api" PORT="$port" PUBLIC_URL="http://localhost:$port" "$@" node "$tmp/console/dist/server/main.js" >>"$tmp/console.log" 2>&1
}

# wait_for URL...: until each answers, for up to 30 seconds.
wait_for() {
    for url in "$@"; do
        for _ in $(seq 150); do
            curl -s -o /dev/null "$url" && break
            sleep 0.2
        done
        curl -s -o /dev/null "$url" || { echo "e2e: $url never answered" >&2; return 1; }
    done
}

mock() {
    local api="http://localhost:$ports" site="http://localhost:$((ports + 1))" unlinked="http://localhost:$((ports + 2))" owned="http://localhost:$((ports + 7))"
    local -x API="$api" CONSOLE="$site" UNLINKED="$unlinked" OWNED="$owned"
    start env PORT="$ports" python3 test/e2e/mock_api.py
    console $((ports + 1)) "$api" SERVICES_URL="$api/_services"
    console $((ports + 2)) "$api"
    console $((ports + 7)) "$api" FORGE_URL=https://git.acme.example REPO_URL=https://code.acme.example/it/uz PRIVACY_URL="$api/_services"
    wait_for "$api/account" "$site/" "$unlinked/" "$owned/"
    local test
    for test in own_links split_panes workspace_power admin_shell work_projects work_board work_documents membership; do
        walk "$test"
    done
}

journey() {
    echo "e2e: building the API and IAM"
    make -s -C ../api build
    make -s -C ../iam build
    local profile=fast
    [ "${RELEASE:-0}" != 1 ] || profile=release
    local api_bin iam_bin
    api_bin="$(git rev-parse --show-toplevel)/target/$profile/uz-agent-api"
    iam_bin="$(git rev-parse --show-toplevel)/target/$profile/uz-iam"
    [ "${E2E_HOST:-fake}" != real ] || real_host "$profile"

    # In memory: how busy the machine's disk is says nothing about the console.
    podman run -d --rm --name "$db" -e POSTGRES_PASSWORD=test -e POSTGRES_DB=api \
        --tmpfs /var/lib/postgresql/data -p 127.0.0.1::5432 docker.io/library/postgres:17-alpine >/dev/null
    # Over TCP: the one that only makes the database first answers on its
    # socket alone, and stops before the real one starts.
    for _ in $(seq 60); do
        podman exec "$db" pg_isready -h 127.0.0.1 -U postgres -q 2>/dev/null && break
        sleep 0.5
    done
    local port
    port=$(podman port "$db" 5432 | head -n 1)
    port=${port##*:}
    podman exec "$db" createdb -U postgres iam
    local iam_db="postgres://postgres:test@127.0.0.1:$port/iam"

    local api="http://localhost:$((ports + 3))" iam="http://localhost:$((ports + 4))" site="http://localhost:$((ports + 5))"
    local cloud=$((ports + 6))

    # Only these settings: none of the shell's UZCODE_AGENT_* or UZ_IAM_*
    # (Stripe, SMTP) and no .env, so codes go to IAM's log and billing is off.
    local secret="e2e-$RANDOM$RANDOM$RANDOM"
    # `$tmp/iam ARGS...` is `uz-iam iam ARGS...` on IAM's database: the
    # journey gives its new account what it needs with it.
    printf '#!/bin/sh\ncd %q && exec env -i PATH="$PATH" NO_COLOR=1 UZ_IAM_DATABASE_URL=%q %q iam "$@"\n' \
        "$tmp" "$iam_db" "$iam_bin" >"$tmp/iam"
    chmod +x "$tmp/iam"
    # The console logs in at IAM as uzcode-console; Forgejo is a site that
    # needs login.forgejo, so the journey's new account gets IAM's "you
    # need access" page there.
    mkdir "$tmp/oidc-clients"
    printf '{"secret": "e2e-console", "redirect_uris": ["%s/auth/callback"], "post_logout_redirect_uris": ["%s/"], "anyone": true, "starts_trial": true, "subjects": true}' \
        "$api" "$site" \
        >"$tmp/oidc-clients/uzcode-console"
    printf '{"secret": "e2e-forgejo", "redirect_uris": ["http://git.e2e.test/user/oauth2/uzcode/callback"], "permission": "login.forgejo"}' \
        >"$tmp/oidc-clients/forgejo"
    start env -i -C "$tmp" PATH="$PATH" HOME="$HOME" RUST_LOG=info NO_COLOR=1 \
        UZ_IAM_BIND="127.0.0.1:$((ports + 4))" \
        UZ_IAM_PUBLIC_URL="$iam" \
        UZ_IAM_DATABASE_URL="$iam_db" \
        UZ_IAM_SECRET_KEY="iam-$secret" \
        UZ_IAM_APP_REQUIRED="${E2E_APP_REQUIRED:-1}" \
        UZ_IAM_OIDC_CLIENTS_DIR="$tmp/oidc-clients" \
        "$iam_bin" serve >"$tmp/iam.log" 2>&1
    wait_for "$iam/health" || { tail -n 30 "$tmp/iam.log" >&2; return 1; }
    start env -i -C "$tmp" PATH="$PATH" HOME="$HOME" RUST_LOG=info NO_COLOR=1 \
        UZCODE_AGENT_NODE_NAME=e2e \
        UZCODE_AGENT_BIND="127.0.0.1:$((ports + 3))" \
        UZCODE_AGENT_INTERNAL_URL="http://127.0.0.1:$((ports + 3))" \
        UZCODE_AGENT_PUBLIC_URL="$api" \
        UZCODE_AGENT_CONSOLE_URL="$site" \
        UZCODE_AGENT_DATABASE_URL="postgres://postgres:test@127.0.0.1:$port/api" \
        UZCODE_AGENT_SECRET_KEY="$secret" \
        UZCODE_AGENT_IAM_URL="$iam" \
        UZCODE_AGENT_IAM_CLIENT_SECRET=e2e-console \
        UZCODE_AGENT_IAM_CACHE_SECONDS=0 \
        UZCODE_AGENT_HETZNER_API_BASE="http://127.0.0.1:$cloud" \
        "$api_bin" >"$tmp/api.log" 2>&1
    console $((ports + 5)) "$api"
    wait_for "$api/health" "$site/" || { tail -n 30 "$tmp/api.log" >&2; return 1; }

    CONSOLE="$site" API="$api" IAM_URL="$iam" IAM_LOG="$tmp/iam.log" IAM="$tmp/iam" CLOUD_PORT="$cloud" walk journey ||
        { echo "e2e: the API's log ends:" >&2; tail -n 30 "$tmp/api.log" >&2; echo "e2e: IAM's log ends:" >&2; tail -n 30 "$tmp/iam.log" >&2; return 1; }
}

# real_host PROFILE: uzcoded built from this checkout and the image of the
# host it goes on, for test/e2e/real_host.py.
real_host() {
    echo "e2e: building uzcoded and the host's image"
    make -s -C ../daemon uzcoded
    # By its id: the name is whichever run's built it last.
    local image
    image=$("${host_podman[@]}" build -q -t localhost/uz-e2e-host test/e2e/real_host)
    host="$db-host"
    # A kept one is for a look, and the slot's next run isn't to take it away.
    [ -z "${E2E_KEEP_HOST:-}" ] || host="uz-e2e-host-$$"
    export E2E_HOST E2E_HOST_CONTAINER="$host" E2E_HOST_IMAGE="$image" \
        E2E_UZCODED="$(git rev-parse --show-toplevel)/target/$1/uzcoded" E2E_PODMAN="${host_podman[*]}"
}

case "${1:-all}" in
mock) parts=(mock) ;;
journey) parts=(journey) ;;
all) parts=(mock journey) ;;
*) echo "usage: e2e.sh [mock|journey]" >&2; exit 2 ;;
esac
take_slot
# Without fd 9: a build server or a container would hold the slot long after.
{
    build
    for part in "${parts[@]}"; do "$part"; done
} 9>&-
