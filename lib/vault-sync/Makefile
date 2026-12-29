# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

NAME := uzcode-vault-sync
EXTRA_SOURCES := Containerfile

include ../rust.mk

IMAGE ?= localhost/uzcode-vault-sync

.PHONY: image push deploy e2e

# Builds the image at the latest push (origin's branch), not the working tree.
image:
	./scripts/image.sh build $(IMAGE)

# Pushes it to the cluster's registry as <commit> and latest.
push: image
	./scripts/image.sh push $(IMAGE)

# Pushes it and rolls vault-sync out at it.
deploy: push
	./scripts/image.sh deploy $(IMAGE)

# Runs it on a throwaway vault and a throwaway cluster, in containers here.
e2e:
	./scripts/e2e.sh
