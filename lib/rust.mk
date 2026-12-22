# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

# Shared rules for the Rust crates in the workspace (see /Cargo.toml).
# A crate's Makefile sets NAME (its package name), BIN (its binary name,
# uz-<group>-<command> after the uz command that runs it), optionally
# EXTRA_BINS (other binaries the same package builds and installs - e.g.
# the daemon's control-node tools), EXTRA_SOURCES, PREFIX and ALIASES
# (other names install and link add as symlinks to BIN), and then
# includes this file. CARGO_ARGS are added to cargo build, e.g. --bin to
# leave out a binary that is built on its own. FEATURE_ARGS are added to
# every cargo build, test and clippy, e.g. --features server.

ROOT_DIR ?= $(abspath $(dir $(lastword $(MAKEFILE_LIST)))..)
include $(ROOT_DIR)/lib/profile.mk
SOURCES := $(shell find src -type f) $(wildcard build.rs) $(ROOT_DIR)/lib/version.rs Cargo.toml $(ROOT_DIR)/Cargo.lock $(EXTRA_SOURCES)
BIN ?= $(NAME)
EXTRA_BINS ?=
BINS := $(BIN) $(EXTRA_BINS)
OUTPUT := $(ROOT_DIR)/target/$(PROFILE)/$(BIN)
OUTPUTS := $(addprefix $(ROOT_DIR)/target/$(PROFILE)/,$(BINS))
DESTDIR ?= /
PREFIX ?= /usr/local
INSTALL_BIN := $(DESTDIR)$(patsubst /%,%,$(PREFIX))/bin/$(BIN)
INSTALL_BINS := $(addprefix $(dir $(INSTALL_BIN)),$(BINS))
LINK_BIN := $(HOME)/.local/bin/$(BIN)
LINK_BINS := $(addprefix $(dir $(LINK_BIN)),$(BINS))
ALIASES ?=
INSTALL_ALIASES := $(addprefix $(dir $(INSTALL_BIN)),$(ALIASES))
LINK_ALIASES := $(addprefix $(dir $(LINK_BIN)),$(ALIASES))
# lib/uz's deb target stages every uz-* binary here for the one uz package.
# The old ALIASES names stay out of it.
DEB_ROOT ?= $(ROOT_DIR)/lib/uz/pkg/debian
DEB_BINS := $(filter uz-%,$(BINS))
# Only those are built for it: a crate with none (the autoscaler, which
# ships as an image) builds nothing for the deb.
DEB_OUTPUTS := $(addprefix $(ROOT_DIR)/target/$(PROFILE)/,$(DEB_BINS))
CARGO_ARGS ?=
FEATURE_ARGS ?=

.PHONY: all build check install uninstall link unlink deb-stage test lint fmt clean

all: build

build: $(OUTPUTS)

$(OUTPUTS) &: $(SOURCES)
	@$(CARGO) build -p $(NAME) --profile $(PROFILE) $(FEATURE_ARGS) $(CARGO_ARGS)
	@touch $(OUTPUTS)

install: $(INSTALL_BINS) $(INSTALL_ALIASES)

$(INSTALL_BINS): $(dir $(INSTALL_BIN))%: $(ROOT_DIR)/target/$(PROFILE)/%
	@install -d $(@D)
	@install -m 0755 $< $@

$(INSTALL_ALIASES): $(INSTALL_BIN)
	@ln -sf $(BIN) $@

link: $(OUTPUTS)
	@mkdir -p $(dir $(LINK_BIN))
	@$(foreach bin,$(BINS),ln -sf $(ROOT_DIR)/target/$(PROFILE)/$(bin) $(dir $(LINK_BIN))$(bin);)
	@$(foreach alias,$(LINK_ALIASES),ln -sf $(BIN) $(alias);)

unlink:
	@rm -f $(LINK_BINS) $(LINK_ALIASES)

# Double-colon so a crate can add its own files (see lib/mkdeb).
deb-stage:: $(DEB_OUTPUTS)
	@install -d $(DEB_ROOT)/usr/bin
	@$(foreach bin,$(DEB_BINS),install -m 0755 $(ROOT_DIR)/target/$(PROFILE)/$(bin) $(DEB_ROOT)/usr/bin;)

check:
	@cargo fmt -p $(NAME) --check
	@$(CARGO) clippy -p $(NAME) $(FEATURE_ARGS) --all-targets -- -D warnings
	@$(CARGO) test -p $(NAME) $(FEATURE_ARGS)

test:
	@$(CARGO) test -p $(NAME) $(FEATURE_ARGS)

lint:
	@$(CARGO) clippy -p $(NAME) $(FEATURE_ARGS) --all-targets -- -D warnings

fmt:
	@cargo fmt -p $(NAME)

uninstall:
	@rm -f $(INSTALL_BINS) $(INSTALL_ALIASES)

clean:
	@$(CARGO) clean -p $(NAME)
