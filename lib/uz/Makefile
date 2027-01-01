# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

ROOT_DIR ?= $(abspath ../..)
SOURCES := $(shell find src tests -type f) build.rs $(ROOT_DIR)/lib/version.rs Cargo.toml $(ROOT_DIR)/Cargo.lock
include $(ROOT_DIR)/lib/profile.mk
# build builds for the host, without --target, so uz shares target/$(PROFILE)
# and its compiled dependencies with the other crates. deb and dist build the
# static musl binaries that ship, for the machine's own arch;
# TARGET=aarch64-unknown-linux-musl cross-builds them (and build) for arm.
TARGET ?=
DIST_TARGET := $(or $(TARGET),$(shell uname -m)-unknown-linux-musl)
ARCH := $(firstword $(subst -, ,$(DIST_TARGET)))
BINS := uz uz-secret-encrypt uz-secret-decrypt uz-sync uz-kube-sync uz-image-push uz-image-pull uz-secret \
	uz-image uz-secret-cert uz-deb uz-db uz-net uz-daemon uz-vm uz-new \
	uz-agent uz-profile uz-terminal uz-mail uz-mail-configure uz-mail-settings uz-mail-domain uz-mail-account uz-mail-pull uz-mail-view uz-mail-send uz-dns uz-fs uz-kube-logs uz-kube-usage uz-kube-group uz-bastion-replace uz-kube-snapshot uz-kube-vault uz-kube-database uz-kube-kit uz-kube-login uz-kube-context uz-kube-restore uz-kube-egress uz-kube-exposure uz-kube-outsider uz-kube-volume uz-forward uz-workspace uz-ci uz-try uz-work
OUT_DIR := $(ROOT_DIR)/target/$(TARGET:%=%/)$(PROFILE)
OUTPUTS := $(addprefix $(OUT_DIR)/,$(BINS))
DIST_OUTPUTS := $(addprefix $(ROOT_DIR)/target/$(DIST_TARGET)/$(PROFILE)/,$(BINS))
DESTDIR ?= /
PREFIX ?= /usr/local
BIN_DIR := $(DESTDIR)$(patsubst /%,%,$(PREFIX))/bin
INSTALLED := $(addprefix $(BIN_DIR)/,$(BINS))
# Former standalone tools that uz-secret still answers to by name.
SECRET_ALIASES := getsecret keychain rchain ghchain ensure_secret ensure_vault rotate_keychain_pass
INSTALLED_ALIASES := $(addprefix $(BIN_DIR)/,$(SECRET_ALIASES))
VERSION ?= $(shell git describe --tags --match 'v*' --abbrev=0 2>/dev/null | sed 's/^v//')
DEB_ROOT := $(CURDIR)/pkg/debian

.PHONY: all build check install uninstall test lint fmt deb dist publish clean ci-image ci-push vault-image vault-push

all: build

build: $(OUTPUTS)

$(OUTPUTS) &: $(SOURCES)
	@$(CARGO) build -p uz --profile $(PROFILE) $(TARGET:%=--target %)
	@touch $(OUTPUTS)

install: $(INSTALLED) $(INSTALLED_ALIASES)

$(INSTALLED): $(BIN_DIR)/%: $(OUT_DIR)/%
	@install -d $(@D)
	@install -m 0755 $< $@

$(INSTALLED_ALIASES): $(BIN_DIR)/uz-secret
	@ln -sf uz-secret $@

check:
	@cargo fmt -p uz --check
	@$(CARGO) clippy -p uz --all-targets -- -D warnings
	@$(CARGO) test -p uz

test:
	@$(CARGO) test -p uz

lint:
	@$(CARGO) clippy -p uz --all-targets -- -D warnings

fmt:
	@cargo fmt -p uz

# One package for uz and all its commands: the uz-* binaries built here and
# by every lib/* crate (deb-stage in lib/rust.mk), packed by the uz just
# built, so uz deb runs the uz-deb-build next to it.
deb:
	@$(MAKE) --no-print-directory build TARGET=$(DIST_TARGET)
	@rm -rf $(DEB_ROOT)
	@install -d $(DEB_ROOT)/usr/bin
	@install -m 0755 $(DIST_OUTPUTS) $(DEB_ROOT)/usr/bin
	@cd $(ROOT_DIR) && DEB_ROOT=$(DEB_ROOT) MAKE=$(MAKE) ./scripts/each_lib.sh deb-stage
	@$(DEB_ROOT)/usr/bin/uz deb build -v "$(VERSION)" -o $(ROOT_DIR)/dist

# uz-ARCH-linux.tar.gz too, the same commands in bin/, for mise
# (forgejo:uzcode/uzcode) and anywhere a .deb won't do.
dist: deb
	@tar -C $(DEB_ROOT)/usr --owner=0 --group=0 -czf $(ROOT_DIR)/dist/uz-$(ARCH)-linux.tar.gz bin

publish: dist
	@cd $(ROOT_DIR) && $(DEB_ROOT)/usr/bin/uz deb publish

# The image of `uz ci`'s controller, with the static uz-ci in it, and its
# push to the cluster's registry (REGISTRY, else registry_host).
CI_IMAGE ?= localhost/uzcode-ci
TAG ?= $(shell git rev-parse --short HEAD)
REGISTRY ?=

ci-image:
	@$(CARGO) build -p uz --bin uz-ci --profile $(PROFILE) --target $(DIST_TARGET)
	@./scripts/ci-image.sh build $(ROOT_DIR)/target/$(DIST_TARGET)/$(PROFILE)/uz-ci $(CI_IMAGE) $(TAG)

ci-push: ci-image
	@./scripts/ci-image.sh push $(CI_IMAGE) $(TAG) $(REGISTRY)

# The image of the `backup` containers, the password vault's and the
# databases', with the static uz-kube-vault and uz-kube-database in it, and
# its push to the cluster's registry.
VAULT_IMAGE ?= localhost/uzcode-vault

vault-image:
	@$(CARGO) build -p uz --bin uz-kube-vault --bin uz-kube-database --profile $(PROFILE) --target $(DIST_TARGET)
	@./scripts/vault-image.sh build $(ROOT_DIR)/target/$(DIST_TARGET)/$(PROFILE) $(VAULT_IMAGE) $(TAG)

vault-push: vault-image
	@./scripts/vault-image.sh push $(VAULT_IMAGE) $(TAG) $(REGISTRY)

uninstall:
	@rm -f $(INSTALLED) $(INSTALLED_ALIASES)

clean:
	@$(CARGO) clean -p uz
