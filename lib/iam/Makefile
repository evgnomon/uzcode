# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

# The library (linked by uz-agent-api) and iam.clusterlean.com's binary,
# uz-iam, which only builds with the `server` feature. Built here it's `uz
# iam` too (`cli`, staff's commands from the mesh); the image is `server`
# alone.
NAME := iam
BIN := uz-iam
FEATURE_ARGS := --features cli
EXTRA_SOURCES := $(shell find migrations -type f)
TEST_DB_PORT ?= 55433
# The database tests run against lib/api's `make test-db` while it is up,
# and skip themselves when it isn't.
export UZ_IAM_TEST_DATABASE_URL ?= postgres://postgres:test@127.0.0.1:$(TEST_DB_PORT)/api

include ../rust.mk

.PHONY: run push rollout deploy

run:
	@cargo run -p $(NAME) $(FEATURE_ARGS) -- serve

# Builds the latest push into an image and pushes it to the cluster's
# registry; see scripts/deploy.sh.
push:
	@./scripts/deploy.sh push $(REGISTRY)

# Points iam/iam at the latest push and checks it answers.
rollout:
	@./scripts/deploy.sh rollout $(REGISTRY)

deploy:
	@./scripts/deploy.sh $(REGISTRY)
