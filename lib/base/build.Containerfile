# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

# The build image: the workspace image with everything a uzcode build and
# release job would otherwise install first (scripts/ci_dist_setup.sh),
# so a job starts compiling straight away. The `build` label of the uzcode
# CI pool runs it (.forgejo/workflows/{build,release}.yaml). Build context:
# the repo root, for rust-toolchain.toml and lib/console/package.json.
ARG BASE=localhost/uzcode-base:latest
FROM ${BASE}

# The build deps ci_dist_setup.sh would apt install: musl for the static
# uz and uzcoded, and the C libraries the crates link against.
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools jq \
      libx11-dev libxt-dev libsm-dev libice-dev libselinux1-dev \
      libvirt-dev libisoburn-dev libisofs-dev libburn-dev \
 && rm -rf /var/lib/apt/lists/*

# Rust, system-wide: the toolchain and targets rust-toolchain.toml names,
# also the default outside the checkout. A job with a newer
# rust-toolchain.toml gets what's new from rustup on its first cargo.
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo
ENV PATH=/usr/local/cargo/bin:/usr/local/go/bin:${PATH}
COPY rust-toolchain.toml /tmp/toolchain/
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal --default-toolchain none \
 && cd /tmp/toolchain && rustup toolchain install && rustup default "$(rustup show active-toolchain | cut -d' ' -f1)" \
 && cd / && rm -rf /tmp/toolchain \
 && cargo --version

# sccache, the compile cache every job shares: the uz CI pool gives the
# jobs its settings and key (`uz ci up POOL --cache true`), and
# ci_dist_setup.sh turns it on when they're there. The release binary,
# checked against its checksum.
ARG TARGETARCH
ARG SCCACHE_VERSION=0.22.0
ARG SCCACHE_SHA256_amd64=4b3f16ecc0fb2062961848ec79443fe1a925be80b9d1f9a6985a4fbd839e357c
ARG SCCACHE_SHA256_arm64=cacd62d3ca19167f6ab9a0aeb571bef7b1da368ef008817f3f40074ffa5aceb0
RUN arch="${TARGETARCH:-$(dpkg --print-architecture)}" \
 && eval "sum=\${SCCACHE_SHA256_${arch}}" \
 && triple="$([ "$arch" = arm64 ] && echo aarch64 || echo x86_64)-unknown-linux-musl" \
 && curl -fsSL -o /tmp/sccache.tar.gz \
      "https://github.com/mozilla/sccache/releases/download/v${SCCACHE_VERSION}/sccache-v${SCCACHE_VERSION}-${triple}.tar.gz" \
 && echo "${sum}  /tmp/sccache.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/sccache.tar.gz -C /usr/local/bin --strip-components=1 --wildcards '*/sccache' \
 && rm /tmp/sccache.tar.gz \
 && sccache --version

# uv for the Python libs, pnpm (the version lib/console/package.json names)
# for the console, and Go for the tools lib/configurator installs.
COPY lib/console/package.json /tmp/console/package.json
RUN curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh \
 && npm install -g --silent --prefix /usr/local "$(jq -r .packageManager /tmp/console/package.json)" \
 && rm -rf /tmp/console \
 && go_version="$(curl -fsSL 'https://go.dev/VERSION?m=text' | head -1)" \
 && arch="${TARGETARCH:-$(dpkg --print-architecture)}" \
 && curl -fsSL "https://go.dev/dl/${go_version}.linux-${arch}.tar.gz" | tar -xz -C /usr/local \
 && uv --version && pnpm --version && go version
