# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# What a workspace made with `uz ws up NAME --drive` runs, as root, instead
# of the image's entrypoint alone (uz::workspace::Drive): the entrypoint as
# ever, and uz --drive --silent as the workspace's user beside it.
set -u

drive() {
    user=${UZCODE_USER:-dev}
    from=/etc/uzcode-drive
    to=/run/uzcode-drive

    # The entrypoint makes the user and its home, then sshd answers.
    until (exec 3<>/dev/tcp/127.0.0.1/22) 2>/dev/null; do sleep 1; done
    home=$(getent passwd "$user" | cut -d: -f6)

    # What's secret stays out of /home, which is on a volume.
    install -d -m 0700 -o "$user" -g "$user" "$to"
    for file in agent.yaml git-credential; do
        install -m 0600 -o "$user" -g "$user" "$from/$file" "$to/$file"
    done
    install -d -o "$user" -g "$user" "$home/.config" "$home/.config/uzcode"
    config=$home/.config/uzcode/agent.yaml
    if [ -e "$config" ] && [ ! -L "$config" ]; then
        echo "uz drive: this workspace has an agent.yaml of its own; using it, so it needs drive_api_key: too"
    else
        ln -sfn "$to/agent.yaml" "$config"
    fi

    # Git for the whole container, which is new on each start.
    forge=$(cat "$from/forge")
    git config --system user.name "$(cat "$from/author")"
    git config --system user.email "$(cat "$from/email")"
    git config --system "credential.$forge.helper" \
        "!f() { [ \"\$1\" != get ] || cat $to/git-credential; }; f"

    if ! uz help 2>/dev/null | grep -q -e --drive-name; then
        echo "uz drive: the image's $(uz --version) is too old to drive next to others; use a newer image" >&2
        return
    fi
    while :; do
        runuser -u "$user" -- env HOME="$home" USER="$user" LOGNAME="$user" SHELL=/bin/bash \
            UZ_API="$(cat "$from/api")" UZ_FORGE="$forge" UZ_DRIVE_NAME="$UZCODE_WORKSPACE" \
            bash -c 'cd && exec uz --drive --silent' </dev/null
        echo "uz drive: uz ended ($?); again in a minute"
        sleep 60
    done
}

drive &
exec /usr/local/sbin/uzcode-workspace
