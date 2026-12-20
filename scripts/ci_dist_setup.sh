#!/bin/bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

# Gets a CI job ready for make dist: the apt build deps, uv, pnpm and Go,
# uz and uz-deb-build on PATH (the lib dists pack with uz deb build, which
# runs uz-deb-build), and CPython in /usr/local for vim to link against.
# The jobs run in the uzcode-build image (lib/base/build.Containerfile),
# which has the toolchains already, so this only does what's still missing;
# in a bare image it installs it all. With the pool's compile cache in the
# environment (`uz ci up POOL --cache true`) it turns sccache on.
# The build and release workflows both run it, so a dist that would break
# the release breaks the build first. SKIP (as in each_lib.sh) leaves out
# the alacritty and python deps and the CPython build.
# Run from the repo root.

set -euo pipefail

skip=" ${SKIP:-} "
release="${RELEASE:-0}"
profile="${PROFILE:-$([[ "$release" == 1 ]] && echo release || echo fast)}"
# A release ships the static uz (lib/uz dist), so that's the one built here
# for the tools: the dist finds it built and doesn't build uz again.
uz_target="$([[ "$release" == 1 ]] && echo "$(uname -m)-unknown-linux-musl" || true)"
bin="$HOME/.local/bin"
uz_bin="$PWD/target/${uz_target:+$uz_target/}$profile"
export PATH="$bin:$uz_bin:$PATH"
echo "$bin" >>"${GITHUB_PATH:-/dev/null}"
echo "$uz_bin" >>"${GITHUB_PATH:-/dev/null}"
setenv() { echo "$1=$2" >>"${GITHUB_ENV:-/dev/null}"; export "$1=$2"; }

# rust-toolchain.toml picks the toolchain and targets once rustup is there.
if ! command -v cargo >/dev/null; then
    curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
    export PATH="$HOME/.cargo/bin:$PATH"
    echo "$HOME/.cargo/bin" >>"${GITHUB_PATH:-/dev/null}"
    rustup toolchain install
fi

# The compile cache, when the pool gives one: every rustc goes through
# sccache, keyed without the job's own checkout path, so the next job hits
# what this one compiled. Incremental builds can't be cached, and a cache
# that's down only means compiling it all.
if [[ -n "${SCCACHE_BUCKET:-}" ]] && command -v sccache >/dev/null; then
    if sccache --start-server; then
        setenv RUSTC_WRAPPER sccache
        setenv SCCACHE_BASEDIRS "$PWD"
        setenv CARGO_INCREMENTAL 0
    else
        echo "sccache didn't start; building without the cache" >&2
    fi
fi

packages=(musl-tools jq libx11-dev libxt-dev libsm-dev libice-dev libselinux1-dev
    libvirt-dev libisoburn-dev libisofs-dev libburn-dev)
missing=()
for p in "${packages[@]}"; do
    dpkg-query -W -f '${Status}' "$p" 2>/dev/null | grep -q 'ok installed' || missing+=("$p")
done
[[ "$skip" == *" alacritty "* && "$skip" == *" python "* && ${#missing[@]} -eq 0 ]] ||
    sudo apt-get update
[[ "$skip" == *" alacritty "* ]] || make -C lib/alacritty build-deps
[[ "$skip" == *" python "* ]] || make -C lib/python build-deps
[[ ${#missing[@]} -eq 0 ]] ||
    sudo apt-get install -y --no-install-recommends "${missing[@]}"

# uv for the Python libs, and the pnpm lib/console/package.json names for
# the console (node comes with the uzcode-base image the jobs run in).
command -v uv >/dev/null ||
    curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR="$bin" UV_NO_MODIFY_PATH=1 sh
command -v pnpm >/dev/null ||
    npm install -g --silent --prefix "$HOME/.local" "$(jq -r .packageManager lib/console/package.json)"
# Go for the tools lib/configurator installs with go install.
if ! command -v go >/dev/null; then
    mise install -q go@latest
    go_bin="$(mise where go@latest)/bin"
    export PATH="$go_bin:$PATH"
    echo "$go_bin" >>"${GITHUB_PATH:-/dev/null}"
fi

make -s -C lib/uz build TARGET="$uz_target"
make -s -C lib/mkdeb link

[[ "$skip" == *" python "* ]] && exit 0
make -s -C lib/python build
sudo env PATH="$PATH" RELEASE="$release" PROFILE="$profile" make -s -C lib/python install
sudo ldconfig
