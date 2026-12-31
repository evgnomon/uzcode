#!/usr/bin/env bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# The browser tests on the built console (`make build` first), each in
# headless Chromium on a fresh profile:
#
#   e2e.sh [mock|journey]   (both, by default)
#
# mock:    the pages against test/e2e/mock_api.py, the console on :8080
#          and the mock on :8000: split panes, workspace power, admin shell,
#          the work packages board, and the services link, the account page
#          and IAM's membership page without a price of their own. A second
#          console on :8082 has no services link.
# journey: a new user's whole journey (test/e2e/journey.py) against the
#          real API and IAM built from this checkout, on a Postgres of their
#          own in podman, with IAM's mail going to its log; the console on
#          :8081, the API on :8001, IAM on :8101, test/e2e/fake_host.py as
#          the host, and test/e2e/fake_cloud.py on :8002 as Hetzner.
#          E2E_HOST=real has a real host instead: uzcoded built from this
#          checkout on a Debian with systemd in a rootful podman container
#          (test/e2e/real_host/), which brings up k3s and runs the
#          workspaces itself; it takes minutes. E2E_KEEP_HOST=1 leaves the
#          container for a look.
#
# Everything it starts is stopped again, pass or fail.
set -euo pipefail
cd "$(dirname "$0")/.."

pids=()
db=""
host=""
tmp=$(mktemp -d)
read -ra host_podman <<<"${E2E_PODMAN:-sudo -n podman}"
cleanup() {
    kill "${pids[@]}" 2>/dev/null || true
    [ -z "$db" ] || podman rm -f "$db" >/dev/null 2>&1 || true
    [ -z "$host" ] || [ -n "${E2E_KEEP_HOST:-}" ] || "${host_podman[@]}" rm -f -t 0 -v "$host" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT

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
    python3 test/e2e/mock_api.py &
    pids+=($!)
    API_URL=http://localhost:8000 PORT=8080 PUBLIC_URL=http://localhost:8080 SERVICES_URL=http://localhost:8000/_services \
        node dist/server/main.js >/dev/null &
    pids+=($!)
    API_URL=http://localhost:8000 PORT=8082 PUBLIC_URL=http://localhost:8082 node dist/server/main.js >/dev/null &
    pids+=($!)
    wait_for http://localhost:8000/account http://localhost:8080/ http://localhost:8082/
    python3 test/e2e/split_panes.py
    python3 test/e2e/workspace_power.py
    python3 test/e2e/admin_shell.py
    python3 test/e2e/work_projects.py
    python3 test/e2e/work_board.py
    python3 test/e2e/membership.py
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

    db="uz-console-e2e-$$"
    podman run -d --rm --name "$db" -e POSTGRES_PASSWORD=test -e POSTGRES_DB=api \
        -p 127.0.0.1::5432 docker.io/library/postgres:17-alpine >/dev/null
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
    printf '{"secret": "e2e-console", "redirect_uris": ["http://localhost:8001/auth/callback"], "post_logout_redirect_uris": ["http://localhost:8081/"], "anyone": true, "starts_trial": true, "subjects": true}' \
        >"$tmp/oidc-clients/uzcode-console"
    printf '{"secret": "e2e-forgejo", "redirect_uris": ["http://git.e2e.test/user/oauth2/uzcode/callback"], "permission": "login.forgejo"}' \
        >"$tmp/oidc-clients/forgejo"
    (cd "$tmp" && exec env -i PATH="$PATH" HOME="$HOME" RUST_LOG=info NO_COLOR=1 \
        UZ_IAM_BIND=127.0.0.1:8101 \
        UZ_IAM_PUBLIC_URL=http://localhost:8101 \
        UZ_IAM_DATABASE_URL="$iam_db" \
        UZ_IAM_SECRET_KEY="iam-$secret" \
        UZ_IAM_APP_REQUIRED="${E2E_APP_REQUIRED:-1}" \
        UZ_IAM_OIDC_CLIENTS_DIR="$tmp/oidc-clients" \
        "$iam_bin" serve >"$tmp/iam.log" 2>&1) &
    pids+=($!)
    wait_for http://localhost:8101/health || { tail -n 30 "$tmp/iam.log" >&2; return 1; }
    (cd "$tmp" && exec env -i PATH="$PATH" HOME="$HOME" RUST_LOG=info NO_COLOR=1 \
        UZCODE_AGENT_NODE_NAME=e2e \
        UZCODE_AGENT_BIND=127.0.0.1:8001 \
        UZCODE_AGENT_INTERNAL_URL=http://127.0.0.1:8001 \
        UZCODE_AGENT_PUBLIC_URL=http://localhost:8001 \
        UZCODE_AGENT_CONSOLE_URL=http://localhost:8081 \
        UZCODE_AGENT_DATABASE_URL="postgres://postgres:test@127.0.0.1:$port/api" \
        UZCODE_AGENT_SECRET_KEY="$secret" \
        UZCODE_AGENT_IAM_URL=http://localhost:8101 \
        UZCODE_AGENT_IAM_CLIENT_SECRET=e2e-console \
        UZCODE_AGENT_IAM_CACHE_SECONDS=0 \
        UZCODE_AGENT_HETZNER_API_BASE=http://127.0.0.1:8002 \
        "$api_bin" >"$tmp/api.log" 2>&1) &
    pids+=($!)
    API_URL=http://localhost:8001 PORT=8081 PUBLIC_URL=http://localhost:8081 node dist/server/main.js >"$tmp/console.log" 2>&1 &
    pids+=($!)
    wait_for http://localhost:8001/health http://localhost:8081/ || { tail -n 30 "$tmp/api.log" >&2; return 1; }

    CONSOLE=http://localhost:8081 API=http://localhost:8001 IAM_URL=http://localhost:8101 IAM_LOG="$tmp/iam.log" IAM="$tmp/iam" python3 test/e2e/journey.py ||
        { echo "e2e: the API's log ends:" >&2; tail -n 30 "$tmp/api.log" >&2; echo "e2e: IAM's log ends:" >&2; tail -n 30 "$tmp/iam.log" >&2; return 1; }
}

# real_host PROFILE: uzcoded built from this checkout and the image of the
# host it goes on, for test/e2e/real_host.py.
real_host() {
    echo "e2e: building uzcoded and the host's image"
    make -s -C ../daemon uzcoded
    "${host_podman[@]}" build -q -t localhost/uz-e2e-host test/e2e/real_host >/dev/null
    host="uz-e2e-host-$$"
    export E2E_HOST E2E_HOST_CONTAINER="$host" E2E_HOST_IMAGE=localhost/uz-e2e-host \
        E2E_UZCODED="$(git rev-parse --show-toplevel)/target/$1/uzcoded" E2E_PODMAN="${host_podman[*]}"
}

case "${1:-all}" in
mock) mock ;;
journey) journey ;;
all)
    mock
    journey
    ;;
*) echo "usage: e2e.sh [mock|journey]" >&2; exit 2 ;;
esac
