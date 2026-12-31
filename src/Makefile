# SPDX-License-Identifier: GPL-2.0
# Front end only, see Kbuild. (DKMS sets KERNELRELEASE, so it cannot tell the two apart.)
KDIR ?= /lib/modules/$(shell uname -r)/build
KBUILD := $(MAKE) -C $(KDIR) M=$(CURDIR) KERNELRELEASE=

.PHONY: all modules clean modules_install
all: modules

modules clean:
	$(KBUILD) $@

modules_install:
	$(KBUILD) modules_install
	depmod -a
