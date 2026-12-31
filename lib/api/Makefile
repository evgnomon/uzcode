# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

NAME := uzcode-agent-api
BIN := uz-agent-api
# The old name, kept for a release so scripts calling it carry on working.
ALIASES := uzcode-agent-api
EXTRA_SOURCES := $(shell find migrations testdata ../iam/src -type f) ../iam/Cargo.toml build.rs
TEST_DB_PORT ?= 55433
# The database tests run against it while `make test-db` is up, and skip
# themselves when it isn't.
export UZCODE_AGENT_TEST_DATABASE_URL ?= postgres://postgres:test@127.0.0.1:$(TEST_DB_PORT)/api
TEST_FORGE_PORT ?= 55434
# The same for the tests against a real Forgejo and `make test-forge`, which
# writes down here where it is and who may do what there.
export UZCODE_AGENT_TEST_FORGE ?= $(abspath ../../target/test-forge.json)
# And the one that has uz drive a package on that forge, a built uz.
export UZCODE_AGENT_TEST_UZ ?= $(abspath ../../target/fast/uz)

include ../rust.mk

.PHONY: run migrate migrate-status test-db test-db-stop test-forge test-forge-stop push rollout deploy

run:
	@cargo run -p $(NAME)

# Bring every database in UZCODE_AGENT_DATABASE_URL and _SHARDS up to date.
migrate:
	@cargo run -q -p $(NAME) -- migrate

migrate-status:
	@cargo run -q -p $(NAME) -- migrate --status

test-db:
	@./scripts/test-db.sh start $(TEST_DB_PORT)

test-db-stop:
	@./scripts/test-db.sh stop

test-forge:
	@./scripts/test-forge.sh start $(TEST_FORGE_PORT) $(UZCODE_AGENT_TEST_FORGE)

test-forge-stop:
	@./scripts/test-forge.sh stop $(UZCODE_AGENT_TEST_FORGE)

# Builds the latest push (origin/master) into an image and pushes it to the
# cluster's registry; see scripts/deploy.sh.
push:
	@./scripts/deploy.sh push $(REGISTRY)

# Points console/api at the latest push and checks it answers.
rollout:
	@./scripts/deploy.sh rollout $(REGISTRY)

deploy:
	@./scripts/deploy.sh $(REGISTRY)
