# SPDX-License-Identifier: GPL-2.0-only
KDIR ?= ../kernel-ksu
ARCH ?= arm64
LLVM ?= 1

.PHONY: modules clean
modules clean:
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)" ARCH="$(ARCH)" LLVM="$(LLVM)" $@
