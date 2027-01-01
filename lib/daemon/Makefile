# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

# The control-node commands, which go into the uz package, and uzcoded,
# which is built and packaged on its own: a static (musl) binary for the
# hosts, released as uzcoded-ARCH (what uz daemon install downloads) and
# as the uzcoded package.
NAME := uz-daemon
BIN := uz-daemon-ctl
# The control-node tools the same package builds: uz-net-mesh is `uz net
# mesh`, uz-net-firewall is `uz net firewall`, uz-net-forget is `uz net
# forget`, uz-kube is `uz kube`, uz-bastion is `uz bastion`.
EXTRA_BINS := uz-net-mesh uz-net-firewall uz-net-forget uz-kube uz-bastion
EXTRA_SOURCES := init/systemd/uzcode.service
# uzcoded is left out of the control-node build, see below.
CARGO_ARGS := $(addprefix --bin ,$(BIN) $(EXTRA_BINS))

include ../rust.mk

# build builds uzcoded for the host, without --target, so it shares
# target/$(PROFILE) and its compiled dependencies with the other crates. dist
# builds the static musl one that ships, for the machine's own arch;
# UZCODED_TARGET=aarch64-unknown-linux-musl cross-builds it (and build) for arm.
UZCODED_TARGET ?=
UZCODED_DIST_TARGET := $(or $(UZCODED_TARGET),$(shell uname -m)-unknown-linux-musl)
UZCODED_ARCH := $(firstword $(subst -, ,$(UZCODED_DIST_TARGET)))
UZCODED := $(ROOT_DIR)/target/$(UZCODED_TARGET:%=%/)$(PROFILE)/uzcoded
UZCODED_DIST := $(ROOT_DIR)/target/$(UZCODED_DIST_TARGET)/$(PROFILE)/uzcoded
UZCODED_ROOT := $(CURDIR)/pkg/debian
DIST_DIR := $(ROOT_DIR)/dist
# The release uz daemon install downloads uzcoded from (see install.rs).
VERSION ?= $(shell git describe --tags --match 'v*' --abbrev=0 2>/dev/null | sed 's/^v//')
export VERSION

.PHONY: uzcoded dist

build: $(UZCODED)

uzcoded: $(UZCODED)

$(UZCODED): $(SOURCES)
	@$(CARGO) build -p $(NAME) --bin uzcoded --profile $(PROFILE) $(UZCODED_TARGET:%=--target %)
	@touch $@

# uzcoded-ARCH for uz daemon install, and the uzcoded package for hosts
# that would rather apt install it: uzcode.service and the scripts in
# debian/ enable and start it.
dist:
	@$(MAKE) --no-print-directory uzcoded UZCODED_TARGET=$(UZCODED_DIST_TARGET)
	@install -Dm755 $(UZCODED_DIST) $(DIST_DIR)/uzcoded-$(UZCODED_ARCH)
	@rm -rf $(UZCODED_ROOT)
	@install -Dm755 $(UZCODED_DIST) $(UZCODED_ROOT)/usr/local/bin/uzcoded
	@install -Dm644 init/systemd/uzcode.service $(UZCODED_ROOT)/usr/lib/systemd/system/uzcode.service
	@install -Dm755 -t $(UZCODED_ROOT)/DEBIAN debian/postinst debian/prerm debian/postrm
	@uz deb build -v "$(VERSION)" -o $(DIST_DIR)
