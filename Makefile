THEOS_PACKAGE_SCHEME = rootless
export ARCHS = arm64

PACKAGE_VERSION := $(shell sed -n 's/^Version: //p' control)

include $(THEOS)/makefiles/common.mk
include $(THEOS_MAKE_PATH)/null.mk

ROOT  = $(THEOS_STAGING_DIR)
SHARE = $(ROOT)/usr/local/share/cyphervault
RUNNER = /var/jb/usr/local/share/cyphervault/cyphervault

internal-stage::
	mkdir -p $(SHARE) $(ROOT)/usr/bin
	install -m 755 payload/cyphervault $(SHARE)/cyphervault
	install -m 644 payload/CypherVault.py $(SHARE)/CypherVault.py
	install -m 644 payload/README.txt $(SHARE)/README.txt
	ln -sf $(RUNNER) $(ROOT)/usr/bin/cyphervault
