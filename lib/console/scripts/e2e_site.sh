#!/usr/bin/env bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# The journey (test/e2e/journey.py) on uzcode.ai itself, where the local
# stack of `make e2e` can't reach: its mail, the Gateway, the relay across
# the API's pods, the release's uzcoded.
#
#   e2e_site.sh [run]   walk it once, now
#   e2e_site.sh daily   what the timer runs: origin/master's journey, from a
#                       worktree of its own, so work in this checkout
#                       doesn't change what's walked
#   e2e_site.sh install has this machine walk it every day: a systemd user
#                       timer (uz-e2e-site.timer), lingering so it runs
#                       with nobody logged in
#
# It walks as an account kept for it, e2e@uzcode.ai, whose mailbox is on
# our own mail server: a mailed code is read from there over IMAP. The
# codes its logins take come from an authenticator app of its own
# (test/e2e/authenticator.py), set up by the first run that finds it has
# none. Its secret is in the vault: the item e2e-uzcode-ai-app of the
# collection console in `core`, which vault-sync keeps as the Secret of that
# name. Should the secret be lost, or the app be gone, a run sets up another
# (`uz-iam iam app` in IAM's pod takes a lost one away). Its
# host is a container kept on this machine (real_host.KeptHost, rootful
# podman), registered once and left running; no server is made for a run.
#
# What it needs is in the cluster (kubectl's current context): the
# account's password, the mailbox's and a Forgejo token of uz-ci's, in the
# Secret console/e2e-uzcode-ai. The first run makes them all: the Secret,
# the mail account (`uz mail account add`), the token (Forgejo's admin
# CLI), then signs the account up through the console and makes it a
# member for good (`uz-iam iam grant` in IAM's pod), so no trial runs out.
#
# A failed run opens an issue on git.clusterlean.com with what failed, the
# end of its log and its screenshot (test/e2e/report.py), or comments on
# the one still open; a passing run closes it. The last run's log and
# screenshot stay in ~/.local/state/uz-e2e-site.
set -euo pipefail
cd "$(dirname "$0")/.."

SITE=${E2E_SITE:-https://uzcode.ai}
API=${E2E_API:-https://api.uzcode.ai}
IAM_URL=${E2E_IAM_URL:-https://iam.clusterlean.com}
EMAIL=${E2E_EMAIL:-e2e@uzcode.ai}
ACCOUNT=${E2E_USER:-uzcode-e2e}
IMAP=${E2E_IMAP:-mail.clusterlean.net}
NS=console
SECRET=e2e-uzcode-ai
APP_SECRET=e2e-uzcode-ai-app
STATE=${XDG_STATE_HOME:-$HOME/.local/state}/uz-e2e-site
UNIT=uz-e2e-site
read -ra podman <<<"${E2E_PODMAN:-sudo -n podman}"

say() { echo "e2e-site: $*" >&2; }

# field KEY: the Secret's KEY, empty when it has none.
field() {
    kubectl -n "$NS" get secret "$SECRET" -o "jsonpath={.data.$1}" 2>/dev/null | base64 -d
}

password() { head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 28; }

# setup: what the kept account needs, made where it's missing.
setup() {
    if ! kubectl -n "$NS" get secret "$SECRET" >/dev/null 2>&1; then
        say "making the Secret $NS/$SECRET"
        kubectl -n "$NS" create secret generic "$SECRET" \
            --from-literal=user="$ACCOUNT" --from-literal=email="$EMAIL" \
            --from-literal=password="$(password)" --from-literal=mail-password="$(password)" >/dev/null
    fi
    if ! uz mail account list "${EMAIL#*@}" | grep -q "^$EMAIL "; then
        say "making the mailbox $EMAIL"
        field mail-password | uz mail account add "$EMAIL" --quota 50M --description "uzcode.ai daily e2e" >/dev/null
    fi
    if [ -z "$(field forgejo-token)" ]; then
        say "making uz-ci a Forgejo token for the issues"
        local pod token
        pod=$(kubectl -n forgejo get pods -l app.kubernetes.io/name=forgejo -o name | head -n 1)
        token=$(kubectl -n forgejo exec "$pod" -c forgejo -- forgejo admin user generate-access-token \
            --username uz-ci --token-name "e2e-site-$(date +%s)" --scopes write:issue --raw | tail -n 1)
        kubectl -n "$NS" patch secret "$SECRET" -p "{\"stringData\":{\"forgejo-token\":\"$token\"}}" >/dev/null
    fi
}

# app_secret: what the account's authenticator app makes its codes from,
# empty when it has none yet.
app_secret() {
    kubectl -n "$NS" get secret "$APP_SECRET" -o 'jsonpath={.data.secret}' 2>/dev/null | base64 -d
}

# in_vault: whether vault-sync keeps the app's secret already.
in_vault() {
    [ "$(kubectl -n "$NS" get secret "$APP_SECRET" -o 'jsonpath={.metadata.labels.app\.kubernetes\.io/managed-by}' 2>/dev/null)" = vault-sync ]
}

# to_vault: hands the app's secret over to the vault, when it isn't there
# yet; a run that can't leaves it to the next.
to_vault() {
    [ -n "$(app_secret)" ] && ! in_vault || return 0
    say "handing $NS/$APP_SECRET over to the vault"
    uz kube vault take "$NS/$APP_SECRET" --reason "the authenticator app of $EMAIL, for uzcode.ai's daily walk" >&2 ||
        say "$NS/$APP_SECRET isn't in the vault yet; the next run tries again"
}

# keep_app FILE: keeps the secret of an app just set up. Its value is never
# an argument or in the log.
keep_app() {
    if in_vault; then
        say "changing the app's secret in the vault"
        uz kube vault set core "$NS/$APP_SECRET" secret <"$1" >&2
        return
    fi
    kubectl -n "$NS" delete secret "$APP_SECRET" --ignore-not-found >/dev/null
    kubectl -n "$NS" create secret generic "$APP_SECRET" --from-file=secret="$1" >/dev/null
    to_vault
}

# iam ARGS...: `uz-iam iam ARGS...` in IAM's pod.
iam() { kubectl -n iam exec iam-0 -c iam -- uz-iam iam "$@"; }

# member: makes the kept account a member for good, once it's there.
member() {
    local held
    held=$(iam show "$EMAIL" 2>/dev/null) || return 0
    grep -qE '^  member( |,|$)' <<<"$held" && ! grep -qE '^  member until' <<<"$held" && return 0
    say "making $EMAIL a member for good"
    iam grant "$EMAIL" role member >/dev/null
}

# walk: the run itself, in a process of its own so a failing step stops
# it (run tees what it says).
walk() {
    setup
    local signup=0
    iam show "$EMAIL" >/dev/null 2>&1 || signup=1
    member
    say "building the kept host's image"
    "${podman[@]}" build -q -t localhost/uz-e2e-host test/e2e/real_host >/dev/null
    # The app IAM has and the secret kept here go together: with one of them
    # missing, the walk sets up a new one.
    local app has new
    app=$(app_secret) || app=""
    has=$(iam app "$EMAIL" 2>/dev/null) || has=""
    case $has in
    *"has no authenticator app"*) app="" ;;
    *"has an authenticator app"*)
        if [ -z "$app" ]; then
            say "the app's secret is lost: taking the app away, to set up another"
            iam app "$EMAIL" remove >/dev/null
        fi
        ;;
    esac
    new=$(mktemp)
    say "walking the journey on $SITE as $EMAIL"
    CONSOLE="$SITE" API="$API" IAM_URL="$IAM_URL" E2E_HOST=kept E2E_PODMAN="${podman[*]}" \
        E2E_USER="$(field user)" E2E_EMAIL="$(field email)" E2E_PASSWORD="$(field password)" E2E_SIGNUP="$signup" \
        E2E_APP_SECRET="$app" E2E_APP_SECRET_FILE="$new" \
        E2E_IMAP="$IMAP" E2E_MAIL_PASSWORD="$(field mail-password)" SHOT="$STATE/shot.png" \
        python3 -u test/e2e/journey.py || walked=$?
    if [ -s "$new" ]; then keep_app "$new"; else to_vault; fi
    rm -f "$new"
    member
    return "${walked:-0}"
}

run() {
    mkdir -p "$STATE"
    local log="$STATE/last.log" how=pass
    rm -f "$STATE/shot.png"
    "$PWD/scripts/e2e_site.sh" walk 2>&1 | tee "$log" || how=fail
    FORGEJO_TOKEN="$(field forgejo-token)" SITE="$SITE" COMMIT="$(git rev-parse HEAD)" \
        python3 test/e2e/report.py "$how" "$log" "$STATE/shot.png"
    [ "$how" = pass ]
}

daily() {
    local repo tree="$STATE/tree"
    repo=$(git rev-parse --show-toplevel)
    mkdir -p "$STATE"
    GIT_TERMINAL_PROMPT=0 git -C "$repo" fetch -q origin master
    if [ -e "$tree/.git" ]; then
        git -C "$tree" checkout -q --detach -f origin/master
    else
        git -C "$repo" worktree add -q --detach "$tree" origin/master
    fi
    exec "$tree/lib/console/scripts/e2e_site.sh" run
}

install() {
    local units=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user path=""
    local tool
    # The tools as this shell finds them (mise's python, kubectl): a user
    # unit starts with little on its PATH.
    for tool in python3 kubectl uz git; do
        path="$path:$(dirname "$(command -v "$tool")")"
    done
    mkdir -p "$units"
    cat >"$units/$UNIT.service" <<EOF
[Unit]
Description=The console's journey on $SITE (lib/console/scripts/e2e_site.sh)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
Environment=PATH=${path#:}:/usr/local/bin:/usr/bin:/bin
ExecStart=$PWD/scripts/e2e_site.sh daily
TimeoutStartSec=45min
EOF
    cat >"$units/$UNIT.timer" <<EOF
[Unit]
Description=The console's journey on $SITE, every day

[Timer]
OnCalendar=*-*-* 06:00:00
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
EOF
    loginctl show-user "$USER" -p Linger | grep -q =yes || sudo -n loginctl enable-linger "$USER"
    systemctl --user daemon-reload
    systemctl --user enable --now "$UNIT.timer" >/dev/null
    say "$(systemctl --user list-timers "$UNIT.timer" --no-pager | sed -n 2p)"
}

case "${1:-run}" in
run) run ;;
walk) walk ;;
daily) daily ;;
install) install ;;
*) echo "usage: e2e_site.sh [run|daily|install]" >&2; exit 2 ;;
esac
