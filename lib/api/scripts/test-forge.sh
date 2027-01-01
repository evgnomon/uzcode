#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

# A throwaway Forgejo in podman for the tests of drive's account on it, set
# as the forgejo and console kube roles set the real one: no logins by
# password, uz-work a site admin, uz-drive an account that sees and writes
# nothing by itself. FILE gets its address and the accounts' tokens.
# Usage: test-forge.sh start <port> <file> | stop <file>

set -euo pipefail

name=uz-api-test-forge
image=codeberg.org/forgejo/forgejo:15

forgejo() { podman exec -u git "$name" forgejo "$@" 2>/dev/null; }

account() {
    local user=$1
    shift
    forgejo admin user create --username "$user" --email "$user@example.com" \
        --random-password --must-change-password=false "$@" >/dev/null
}

token() {
    forgejo admin user generate-access-token --username "$1" --token-name "test-$2" \
        --scopes "$2" --raw | tail -n 1
}

case "${1:?start or stop}" in
start)
    port=${2:?port} file=${3:?file}
    podman rm -f "$name" >/dev/null 2>&1 || true
    podman run -d --name "$name" -p "127.0.0.1:$port:3000" \
        -e FORGEJO__security__INSTALL_LOCK=true \
        -e FORGEJO__database__DB_TYPE=sqlite3 \
        -e FORGEJO__server__ROOT_URL="http://127.0.0.1:$port/" \
        -e FORGEJO__service__ENABLE_BASIC_AUTHENTICATION=false \
        -e FORGEJO__service__ENABLE_INTERNAL_SIGNIN=false \
        -e FORGEJO__quota__ENABLED=true \
        -e FORGEJO__quota_0X2E_default__TOTAL=-1 \
        "$image" >/dev/null
    for _ in $(seq 60); do
        curl -sf "http://127.0.0.1:$port/api/v1/version" >/dev/null && break
        sleep 1
    done
    account boss --admin
    account uz-work --admin
    account ann
    account uz-drive --restricted
    boss=$(token boss all)
    quota() {
        curl -sf -o /dev/null -X "$1" -H "Authorization: token $boss" \
            -H 'Content-Type: application/json' -d "$3" \
            "http://127.0.0.1:$port/api/v1/admin/quota/groups$2"
    }
    # No room of its own, so no forks.
    quota POST '' '{"name": "none", "rules": [{"name": "none", "limit": 0, "subjects": ["size:all"]}]}'
    quota PUT /none/users/uz-drive '{}'
    mkdir -p "$(dirname "$file")"
    (umask 077 && printf '{"url": "http://127.0.0.1:%s", "boss": "%s", "ann": "%s", "merge": "%s", "drive": "%s", "issue": "%s"}\n' \
        "$port" "$boss" "$(token ann all)" "$(token uz-work write:repository)" \
        "$(token uz-drive write:repository)" "$(token uz-drive write:issue)" >"$file")
    ;;
stop)
    podman rm -f -v "$name" >/dev/null
    rm -f "${2:?file}"
    ;;
esac
