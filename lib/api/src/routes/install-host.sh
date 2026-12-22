#!/bin/sh
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
#
# Put the uzcode daemon on this host and have it call home, so it shows up
# at @CONSOLE@/hosts. The hosts page there gives you the whole command,
# with a one-time token in it:
#
#   curl -fsSL @ENDPOINT@/hosts/install | sh -s TOKEN
#
# What it does: downloads uzcoded for this machine from the latest release
# (https://git.clusterlean.com/uzcode/uzcode/releases), checks it against
# the release's SHA256SUMS, installs it with its systemd unit
# (`uzcoded setup`), and leaves the token where the daemon registers with
# it. The daemon then calls home with a secret of its own; the token is
# good once. Running it again with a new token reinstalls and keeps the
# host's place on the page.
#
# UZ_HOST_NAME names the host on the page (default: its hostname).
# UZ_UZCODED installs the uzcoded at that path instead of the release's: a
# build of your own, as the console's journey test puts one on its host.

set -eu

TOKEN="${1:-}"
ENDPOINT="${UZ_UZCODE_API:-@ENDPOINT@}"
CONSOLE="@CONSOLE@"
NAME="${UZ_HOST_NAME:-}"
OWN="${UZ_UZCODED:-}"
RELEASES="https://git.clusterlean.com/uzcode/uzcode/releases"
LATEST="https://git.clusterlean.com/api/v1/repos/uzcode/uzcode/releases/latest"

say() { printf 'uzcode: %s\n' "$*" >&2; }
die() {
  say "$*"
  exit 1
}

[ -n "$TOKEN" ] || die "this needs the token from $CONSOLE/hosts, which gives you the whole command"
case "$TOKEN" in
  *[!A-Za-z0-9._-]*) die "that token doesn't look right; copy the command from $CONSOLE/hosts again" ;;
esac
case "$ENDPOINT" in
  *[\"\\\ ]*) die "UZ_UZCODE_API $ENDPOINT doesn't look like a URL" ;;
  https://* | http://*) ;;
  *) die "UZ_UZCODE_API must be an http(s):// URL, not $ENDPOINT" ;;
esac
case "$NAME" in
  *[!A-Za-z0-9._-]*) die "UZ_HOST_NAME may have letters, digits, dots, dashes and underscores" ;;
esac

[ "$(uname -s)" = Linux ] || die "the daemon runs on Linux with systemd"
[ -d /run/systemd/system ] || die "this host doesn't run systemd, which the daemon needs"
if [ "$(id -u)" = 0 ]; then
  SUDO=""
elif command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
  say "installing as root through sudo"
else
  die "run this as root (or install sudo)"
fi

arch="$(uname -m)"
case "$arch" in
  x86_64 | aarch64) ;;
  *) die "there is no uzcoded for $arch yet (x86_64 and aarch64 are supported)" ;;
esac

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
else
  die "this needs curl or wget to download the daemon"
fi
command -v sha256sum >/dev/null 2>&1 || die "this needs sha256sum (coreutils) to check the download"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

if [ -n "$OWN" ]; then
  [ -f "$OWN" ] || die "UZ_UZCODED $OWN is no file"
  say "installing $OWN, not a release's uzcoded"
  cp "$OWN" "$tmp/uzcoded-$arch"
else
  fetch "$LATEST" "$tmp/latest.json" || die "can't reach $LATEST"
  tag="$(tr ',' '\n' <"$tmp/latest.json" | sed -n 's/^.*"tag_name": *"\([^"]*\)".*$/\1/p' | head -n 1)"
  [ -n "$tag" ] || die "$LATEST names no release"

  say "downloading uzcoded-$arch of $tag"
  fetch "$RELEASES/download/$tag/SHA256SUMS" "$tmp/SHA256SUMS" || die "can't download the SHA256SUMS of $tag"
  grep -q " uzcoded-$arch\$" "$tmp/SHA256SUMS" || die "$tag has no uzcoded for $arch yet"
  fetch "$RELEASES/download/$tag/uzcoded-$arch" "$tmp/uzcoded-$arch" || die "can't download uzcoded-$arch of $tag"
  (cd "$tmp" && grep " uzcoded-$arch\$" SHA256SUMS | sha256sum -c --status) ||
    die "uzcoded-$arch doesn't match the SHA256SUMS of $tag; nothing was installed"
fi
chmod 755 "$tmp/uzcoded-$arch"

# What the host is registered as now, if anything, to tell a new
# registration from it.
state=/var/lib/uzcode/callhome.toml
registration() { $SUDO cat "$state" 2>/dev/null | sha256sum; }
before="$(registration)"

# The token first, so the daemon finds it as it starts.
{
  echo "# Written by $ENDPOINT/hosts/install: a one-time token for the uzcode daemon"
  echo "# to register this host with. The daemon removes it once it has."
  echo ""
  echo "endpoint = \"$ENDPOINT\""
  echo "token = \"$TOKEN\""
  echo "name = \"$NAME\""
} >"$tmp/callhome.toml"
$SUDO install -d -m 750 /etc/uz
$SUDO install -m 600 "$tmp/callhome.toml" /etc/uz/callhome.toml

# The binary goes in place by a rename, which a running daemon doesn't mind,
# and runs from there: /tmp may be mounted noexec.
bin=/usr/local/bin/uzcoded
same=""
if $SUDO cmp -s "$tmp/uzcoded-$arch" "$bin" 2>/dev/null; then same=1; fi
$SUDO install -m 755 "$tmp/uzcoded-$arch" "$bin.new"
$SUDO mv -f "$bin.new" "$bin"
$SUDO "$bin" setup
# A daemon that was running takes the new binary, and the token, now: a
# SIGHUP has it look again (sent by systemd itself, as `kill` may not be
# on the host), a new binary needs a restart.
if [ -n "$same" ]; then
  $SUDO systemctl kill --kill-who=main -s HUP uzcode
else
  $SUDO systemctl restart uzcode
fi

# The daemon drops the token once the API answered: with a registration
# (new, or a new secret for a host registered before), or turned down.
say "waiting for the daemon to call home"
i=0
while [ "$i" -lt 60 ]; do
  if ! $SUDO test -e /etc/uz/callhome.toml; then
    if [ "$(registration)" != "$before" ]; then
      say "done: this host is on $CONSOLE/hosts"
      exit 0
    fi
    die "the token was turned down (used, or it ran out): get a new command at $CONSOLE/hosts"
  fi
  sleep 2
  i=$((i + 1))
done
die "the daemon hasn't called home yet; see what it says with: journalctl -u uzcode"
