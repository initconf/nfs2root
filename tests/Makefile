# Builds the analyzer and runs btest. Point ZEEKBIN at a specific Zeek, e.g.
#   make ZEEKBIN=/opt/zeek/bin
ZEEKBIN ?= $(shell dirname $$(command -v zeek))
all:
	../build.sh $(ZEEKBIN)/spicyz
	PATH=$(ZEEKBIN):$$PATH btest -d
