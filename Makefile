# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

.PHONY: all ci deploy publish build dist version install link clean submodules check typecheck test lint fmt-html fmt headers headers-check authors up reload down logs

$(eval $(shell ./scripts/ci_wrapper.sh --env 2>/dev/null))

VERSION := $(shell git describe --tags --match 'v*' --abbrev=0 2>/dev/null | sed 's/^v//')
export VERSION

ROOT_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
BUILD_DIR := $(ROOT_DIR)/build
export ROOT_DIR BUILD_DIR

include lib/profile.mk

all: build

ci:
	@echo "══════════════════════════════════════════"
	@echo "  CI Environment"
	@echo "══════════════════════════════════════════"
	@echo "  CI_SYSTEM:       $(CI_SYSTEM)"
	@echo "  CI_EVENT:        $(CI_EVENT)"
	@echo "  CI_EVENT_PATH:   $(CI_EVENT_PATH)"
	@echo "  CI_STATE:        $(CI_STATE)"
	@echo "  CI_REF:          $(CI_REF)"
	@echo "  CI_BASE_REF:     $(CI_BASE_REF)"
	@echo "  CI_HEAD_REF:     $(CI_HEAD_REF)"
	@echo "  CI_COMMIT:       $(CI_COMMIT)"
	@echo "  CI_COMMIT_SHORT: $(CI_COMMIT_SHORT)"
	@echo "  CI_MSG:          $(CI_MSG)"
	@echo "  CI_BRANCH:       $(CI_BRANCH)"
	@echo "  CI_TARGET:       $(CI_TARGET)"
	@echo "  CI_ENV:          $(CI_ENV)"
	@echo "  CI_TRACK:        $(CI_TRACK)"
	@echo "  CI_TAG:          $(CI_TAG)"
	@echo "  CI_OWNER:        $(CI_OWNER)"
	@echo "  CI_REPO:         $(CI_REPO)"
	@echo "  CI_SLUG:         $(CI_SLUG)"
	@echo "  CI_URL:          $(CI_URL)"
	@echo "  CI_CHANGE:       $(CI_CHANGE)"
	@echo "  CI_RUN:          $(CI_RUN)"
	@echo "  CI_RUN_URL:      $(CI_RUN_URL)"
	@echo "  CI_ACTOR:        $(CI_ACTOR)"
	@echo "  CI_EMAIL:        $(CI_EMAIL)"
	@echo "  CI_PIPELINE:     $(CI_PIPELINE)"
	@echo "  CI_JOB:          $(CI_JOB)"
	@echo "  CI_TIMESTAMP:    $(CI_TIMESTAMP)"
	@echo "  CI_WORKSPACE:    $(CI_WORKSPACE)"
	@echo "  CI_DIR:          $(CI_DIR)"
	@echo "  CI_PARENT:       $(CI_PARENT)"
	@echo "══════════════════════════════════════════"

# Ships uzcode.ai from the latest push: the API first, then the console
# on it. The console's browser tests go before both: they run the API from
# this checkout, so nothing ships when they fail. The registry is looked up
# before the tests, which build too.
deploy:
	@$(MAKE) -C lib/console registry
	@$(MAKE) -C lib/console e2e
	@$(MAKE) -C lib/api deploy
	@$(MAKE) -C lib/console deploy E2E=

version:
	@echo $(VERSION)

# Local stack (deploy/compose.yml); see scripts/dev.sh.
up reload down logs:
	@./scripts/dev.sh $@

# Each Rust crate builds itself with cargo build -p. A workspace-wide build
# here would resolve features differently and relink every binary to an older
# artifact, so the next make would rebuild them all again.
# Builds the quick fast profile; RELEASE=1 builds release instead.
# python, alacritty and vim (vim-gtk from apt is the one we use) are left
# out, build them by hand with make -C lib/python build,
# make -C lib/alacritty build and make -C lib/vim build.
build:
	@MAKE=$(MAKE) SKIP="alacritty python vim $(SKIP)" ./scripts/each_lib.sh $@

# Debian packages into dist/, each lib making its own with uz deb: lib/uz
# makes one uz package holding uz and every uz-* command. The uz-vim
# package is left out with vim's build, make -C lib/vim dist makes it.
dist:
	@MAKE=$(MAKE) SKIP="vim $(SKIP)" ./scripts/each_lib.sh $@

# install only copies what build staged, so it runs under sudo without cargo.
# alacritty is left out: its binary is busy while the terminal runs, so it
# installs on its own with make -C lib/alacritty install. vim is left out too,
# install it by hand with make -C lib/vim install, and python with
# make -C lib/python install.
install:
	@MAKE=$(MAKE) SKIP="alacritty python vim $(SKIP)" ./scripts/each_lib.sh $@

link:
	@MAKE=$(MAKE) ./scripts/each_lib.sh $@

publish:
	@MAKE=$(MAKE) ./scripts/each_lib.sh $@

submodules:
	git submodule update --init --recursive

clean:
	@rm -rf $(BUILD_DIR)
	@MAKE=$(MAKE) ./scripts/each_lib.sh $@
	@$(CARGO) clean

# The Rust crates under lib/ form one cargo workspace (see Cargo.toml).
check: lint test
	@cargo fmt --all --check

test:
	@$(CARGO) test --workspace

# Type-checks everything without codegen, the quickest loop while editing.
typecheck:
	@$(CARGO) check --workspace --all-targets

lint:
	@$(CARGO) clippy --workspace --all-targets -- -D warnings

fmt-html:
	@if ! command -v djlint >/dev/null 2>&1; then \
		echo "Installing djlint..."; \
		uv tool install djlint; \
	fi
	@echo "Formatting HTML templates with djlint..."; \
	djlint --extension=jinja2 --reformat "lib/api/templates" --indent 2 || true

fmt: fmt-html
	@cargo fmt --all

HGL := target/$(PROFILE)/hgl

headers:
	@$(MAKE) -s -C lib/hgl build
	@$(HGL) fix

headers-check:
	@$(MAKE) -s -C lib/hgl build
	@$(HGL) check

authors:
	@$(MAKE) -s -C lib/hgl build
	@$(HGL) authors
