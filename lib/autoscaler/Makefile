# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

NAME := uzcode-autoscaler
EXTRA_SOURCES := Containerfile

include ../rust.mk

IMAGE ?= localhost/uzcode-autoscaler

.PHONY: image push deploy

# Builds the image at the latest push (origin's branch), not the working tree.
image:
	./scripts/image.sh build $(IMAGE)

# Pushes it to the cluster's registry as <commit> and latest.
push: image
	./scripts/image.sh push $(IMAGE)

# Pushes it and rolls uz-autoscaler out at it.
deploy: push
	./scripts/image.sh deploy $(IMAGE)
