# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

IMAGE ?= localhost/uzcode-console
# The cluster's registry, else the one its `registry` HTTPRoute answers on.
# CONTAINER_REGISTRY: where `make push` sends the image. Falls back to the
# registry HTTPRoute's host, or the legacy REGISTRY variable.
REGISTRY ?= $(CONTAINER_REGISTRY)
# The latest push: the commit origin/master is at.
TAG ?= $(shell ./scripts/k8s.sh tag)
PORT ?= 8080
# The API the pages call; `make -C lib/api run` starts one here.
API_URL ?= http://localhost:8000

.PHONY: all build test e2e e2e-site e2e-daily serve dev image push deploy registry rollout clean

all: build

# pnpm (from mise) links the packages from its one store on the machine,
# so a new checkout or worktree installs in seconds.
node_modules: package.json pnpm-lock.yaml
	pnpm install --frozen-lockfile --silent
	@touch $@

build: node_modules
	pnpm run --silent build

test: node_modules
	pnpm test

# The browser tests, in headless Chromium on a fresh profile: the pages
# against a mock API, then a new user's whole journey against the real API
# built from this checkout, with a Postgres in podman and a stand-in host;
# `make e2e E2E_HOST=real` has uzcoded from this checkout as the host, in a
# rootful podman container with k3s, which takes minutes. It builds the
# console itself, and any number of them run side by side.
e2e:
	./scripts/e2e.sh

# The journey on uzcode.ai itself, as the account kept for it, with a host
# kept for it in podman on this machine; a failure opens an issue with its
# screenshot. `make e2e-daily` has this machine walk it every day.
e2e-site:
	./scripts/e2e_site.sh run

e2e-daily:
	./scripts/e2e_site.sh install

serve: build
	API_URL=$(API_URL) PORT=$(PORT) PUBLIC_URL=http://localhost:$(PORT) node dist/server/main.js

# The pages with hot reload on :5173; they call the API at $(API_URL).
dev: node_modules
	pnpm exec vite

# Builds the latest push, not the working tree.
image:
	./scripts/k8s.sh image $(IMAGE)

push: image
	./scripts/push.sh $(IMAGE) $(TAG) $(REGISTRY)

# What has to pass before a deploy; `make deploy E2E=` when it already did.
E2E ?= e2e

# Runs the browser tests, and only when they pass builds, pushes and rolls
# out the latest push, then checks the site answers. The registry is looked
# up first: the tests build too, for nothing when there's nowhere to push.
deploy: registry $(E2E)
	./scripts/deploy.sh $(REGISTRY)

# Says why when there's no registry to push to.
registry:
	@../../scripts/registry-host.sh $(REGISTRY) >/dev/null

# Only rolls the console out at the latest push; `make push` it first.
rollout:
	./scripts/k8s.sh deploy $(REGISTRY)

clean:
	rm -rf dist node_modules
