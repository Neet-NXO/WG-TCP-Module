# SPDX-License-Identifier: GPL-2.0
# Front end only, see Kbuild. (DKMS sets KERNELRELEASE, so it cannot tell the two apart.)
KDIR ?= /lib/modules/$(shell uname -r)/build
ARCH ?= $(shell uname -m)
KBUILD := $(MAKE) -C $(KDIR) M=$(CURDIR) KERNELRELEASE=

.PHONY: all modules clean modules_install
all: modules

core.S: $(wildcard core/src/*.rs) $(wildcard core/*.sh core/*.py)
	core/build.sh $@ $(ARCH)

modules: core.S
	$(KBUILD) modules

# Keeps core.S: DKMS cleans before it builds, maybe on a machine without rustc.
clean:
	$(KBUILD) clean

modules_install:
	$(KBUILD) modules_install
	depmod -a
