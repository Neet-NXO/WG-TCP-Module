# SPDX-License-Identifier: GPL-2.0
VERSION := $(shell sed -n 's/^\#define WGT_VERSION[[:space:]]*"\(.*\)"/\1/p' src/wg_tcp.h)
KDIR ?= /lib/modules/$(shell uname -r)/build
DESTDIR ?=
DKMSDIR := $(DESTDIR)/usr/src/wg-tcp-$(VERSION)

.PHONY: all module install uninstall dkms-install dkms-uninstall autoload test bench clean

all: module

module:
	$(MAKE) -C src KDIR=$(KDIR)

install: module
	$(MAKE) -C src KDIR=$(KDIR) modules_install

# rebuilds the module automatically whenever the kernel is updated
dkms-install:
	install -d $(DKMSDIR)/src
	install -m 644 src/*.c src/*.h src/Makefile src/Kbuild $(DKMSDIR)/src/
	sed 's/@VERSION@/$(VERSION)/' dkms.conf.in > $(DKMSDIR)/dkms.conf
	dkms add -m wg-tcp -v $(VERSION) || true
	dkms install -m wg-tcp -v $(VERSION) --force

dkms-uninstall:
	dkms remove -m wg-tcp -v $(VERSION) --all || true
	rm -rf $(DKMSDIR)

# load at boot, before any WireGuard interface comes up
autoload:
	install -d $(DESTDIR)/etc/modules-load.d
	echo wg_tcp > $(DESTDIR)/etc/modules-load.d/wg_tcp.conf

uninstall: dkms-uninstall
	rm -f $(DESTDIR)/etc/modules-load.d/wg_tcp.conf

test:
	bench/setup.sh
	bench/build.sh
	tests/run.py

bench:
	bench/setup.sh
	bench/build.sh
	bench/bench.py run -v udp -v wg_tcp -s quick

clean:
	$(MAKE) -C src KDIR=$(KDIR) clean
	rm -rf build
