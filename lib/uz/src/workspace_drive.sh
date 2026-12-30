# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# What a workspace made with `uz ws up NAME --drive` runs, as root, instead
# of the image's entrypoint alone (uz::workspace::Drive): the entrypoint as
# ever, and uz --drive --silent as the workspace's user beside it.
set -u

# agent.yaml (JSON is YAML): the settings of the ConfigMap workspace/drive,
# and the folder of the Secret over them, where a file is a key, dots in its
# name for what's nested.
settings() {
    python3 - "$1" <<'PY'
import json, os, sys

settings = json.loads(os.environ.get("UZ_DRIVE_AGENT") or "{}")
for name in os.listdir(sys.argv[1]):
    # Kubernetes' own links, what git gets, and what exports() is for.
    if name.startswith(("..", "env.")) or name in ("forge_token", "author", "email", "kubeconfig"):
        continue
    *path, last = name.split(".")
    at = settings
    for part in path:
        at = at.setdefault(part, {})
    with open(os.path.join(sys.argv[1], name)) as file:
        at[last] = file.read().strip()
print(json.dumps(settings))
PY
}

# What uz gets in its environment, as lines for its shell: the Secret's
# env.NAME as NAME, and KUBECONFIG ($2) when there's a kubeconfig.
exports() {
    for file in "$1"/env.*; do
        [ -f "$file" ] || continue
        name=${file##*/env.}
        if [[ $name =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
            printf 'export %s=%q\n' "$name" "$(cat "$file")"
        else
            echo "uz drive: env.$name can't be the name of a variable; left out" >&2
        fi
    done
    [ ! -s "$1/kubeconfig" ] || printf 'export KUBECONFIG=%q\n' "$2"
}

drive() {
    user=${UZCODE_USER:-dev}
    from=/etc/uzcode-drive
    to=/run/uzcode-drive

    # The entrypoint makes the user and its home, then sshd answers.
    until (exec 3<>/dev/tcp/127.0.0.1/22) 2>/dev/null; do sleep 1; done
    home=$(getent passwd "$user" | cut -d: -f6)

    # What's secret stays out of /home, which is on a volume.
    install -d -m 0700 -o "$user" -g "$user" "$to"
    settings "$from" | install -m 0600 -o "$user" -g "$user" /dev/stdin "$to/agent.yaml"
    printf 'username=uz\npassword=%s\n' "$(cat "$from/forge_token")" |
        install -m 0600 -o "$user" -g "$user" /dev/stdin "$to/git-credential"
    if [ -s "$from/kubeconfig" ]; then
        install -m 0600 -o "$user" -g "$user" "$from/kubeconfig" "$to/kubeconfig"
    fi
    exports "$from" "$to/kubeconfig" | install -m 0600 -o "$user" -g "$user" /dev/stdin "$to/env"
    install -d -o "$user" -g "$user" "$home/.config" "$home/.config/uzcode"
    config=$home/.config/uzcode/agent.yaml
    if [ -e "$config" ] && [ ! -L "$config" ]; then
        echo "uz drive: this workspace has an agent.yaml of its own; using it, so it needs drive_api_key: too"
    else
        ln -sfn "$to/agent.yaml" "$config"
    fi

    # Git for the whole container, which is new on each start.
    git config --system user.name "$UZ_DRIVE_AUTHOR"
    git config --system user.email "$UZ_DRIVE_EMAIL"
    git config --system "credential.$UZ_FORGE.helper" \
        "!f() { [ \"\$1\" != get ] || cat $to/git-credential; }; f"

    if ! uz help 2>/dev/null | grep -q -e --drive-name; then
        echo "uz drive: the image's $(uz --version) is too old to drive next to others; use a newer image" >&2
        return
    fi
    while :; do
        # UZ_API, UZ_FORGE and UZ_DRIVE_NAME are the pod's.
        runuser -u "$user" -- env HOME="$home" USER="$user" LOGNAME="$user" SHELL=/bin/bash \
            bash -c ". $to/env; cd && exec uz --drive --silent" </dev/null
        echo "uz drive: uz ended ($?); again in a minute"
        sleep 60
    done
}

drive &
exec /usr/local/sbin/uzcode-workspace
