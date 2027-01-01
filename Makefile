# SPDX-License-Identifier: GPL-2.0
VERSION := $(shell sed -n 's/^\#define WGT_VERSION[[:space:]]*"\(.*\)"/\1/p' src/shim.h)
KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build
DESTDIR ?=
DKMSDIR := $(DESTDIR)/usr/src/wg-tcp-$(VERSION)

.PHONY: all module core dist install uninstall dkms-install dkms-uninstall autoload test check bench clean

all: module

module:
	$(MAKE) -C src KDIR=$(KDIR)

# the Rust part, as assembly for the kernel build
core:
	$(MAKE) -C src core.S

install: module
	$(MAKE) -C src KDIR=$(KDIR) modules_install

# what install.sh downloads, see core/dist.sh; run it before releasing changes in src
dist:
	src/core/dist.sh

# rebuilds the module automatically whenever the kernel is updated
# (from core.S, which is installed last to be newer than its sources: no rustc needed then)
dkms-install: core
	install -d $(DKMSDIR)/src/core/src
	install -m 644 src/core/src/*.rs $(DKMSDIR)/src/core/src/
	install -m 644 src/core/Cargo.toml $(DKMSDIR)/src/core/
	install -m 755 src/core/build.sh src/core/kasm.py $(DKMSDIR)/src/core/
	install -m 644 src/*.c src/*.h src/Makefile src/Kbuild $(DKMSDIR)/src/
	install -m 755 uninstall.sh $(DKMSDIR)/
	install -m 644 src/core.S $(DKMSDIR)/src/
	sed 's/@VERSION@/$(VERSION)/' dkms.conf.in > $(DKMSDIR)/dkms.conf
	dkms add -m wg-tcp -v $(VERSION) || true
	dkms install -m wg-tcp -v $(VERSION) -k $(KVER) --force

dkms-uninstall:
	dkms remove -m wg-tcp -v $(VERSION) --all || true
	rm -rf $(DKMSDIR)

# load at boot, before any WireGuard interface comes up
autoload:
	install -d $(DESTDIR)/etc/modules-load.d
	echo wg_tcp > $(DESTDIR)/etc/modules-load.d/wg_tcp.conf

uninstall: dkms-uninstall
	rm -f $(DESTDIR)/etc/modules-load.d/wg_tcp.conf

# unit tests, congestion control in a simulated network, the core on a mock kernel
check:
	cd src/core && cargo test --offline

test: check
	bench/setup.sh
	bench/build.sh
	tests/run.py

bench:
	bench/setup.sh
	bench/build.sh
	bench/bench.py run -v udp -v wg_tcp -s quick

clean:
	$(MAKE) -C src KDIR=$(KDIR) clean
	rm -rf build src/core.S src/core/target
