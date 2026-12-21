# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

IMAGE ?= localhost/uzcode-base
# The build image (build.Containerfile): this one with the toolchains.
BUILD_IMAGE ?= localhost/uzcode-build
# The registry to push to, else registry_host from the user config.
REGISTRY ?=
TAG ?= $(shell git rev-parse --short HEAD)
# The uz release mise installs in the image: the newest v* tag.
UZ_VERSION ?= $(shell git describe --tags --match 'v*' --abbrev=0 2>/dev/null | sed 's/^v//')
ROOT_DIR ?= $(abspath ../..)

.PHONY: image push release build-image build-push

image:
	podman build --network=host --build-arg UZ_VERSION=$(or $(UZ_VERSION),latest) -t $(IMAGE):$(TAG) -f Containerfile .

push: image
	./scripts/push.sh $(IMAGE) $(TAG) uzcode-base $(REGISTRY)

# For everyone: git.clusterlean.com/uzcode/uzcode-base, as the newest v*
# tag and latest, once that release has its uz (scripts/release.sh).
release:
	./scripts/release.sh wait $(UZ_VERSION)
	$(MAKE) image
	./scripts/release.sh push $(IMAGE) $(TAG) $(UZ_VERSION)

# On the base just built, with the repo root as its context.
build-image: image
	podman build --network=host --build-arg BASE=$(IMAGE):$(TAG) -t $(BUILD_IMAGE):$(TAG) -f build.Containerfile $(ROOT_DIR)

build-push: build-image
	./scripts/push.sh $(BUILD_IMAGE) $(TAG) uzcode-build $(REGISTRY)
