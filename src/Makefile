# SPDX-License-Identifier: GPL-2.0
ifneq ($(KERNELRELEASE),)

obj-m := wg_tcp.o
wg_tcp-y := main.o flow.o tx.o rx.o fq.o cc.o fec.o proc.o
ccflags-y += -Wall

else

KDIR ?= /lib/modules/$(shell uname -r)/build
KVARGS ?=

all: modules

modules clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) $(KVARGS) $@

modules_install:
	$(MAKE) -C $(KDIR) M=$(CURDIR) $(KVARGS) modules_install
	depmod -a

.PHONY: all modules clean modules_install

endif
