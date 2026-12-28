SUBDIRS := \
	methods/01-cloudflare-lavarand \
	methods/02-opcode-slicer \
	methods/03-ptload-invariant-binding \
	methods/04-composed-hardened

.PHONY: all build verify clean

all: build

build:
	@for dir in $(SUBDIRS); do \
		$(MAKE) -C $$dir build || exit 1; \
	done

verify:
	@for dir in $(SUBDIRS); do \
		echo "Verifying $$dir"; \
		$(MAKE) -C $$dir verify || exit 1; \
	done

clean:
	@for dir in $(SUBDIRS); do \
		$(MAKE) -C $$dir clean || exit 1; \
	done
	rm -rf common/__pycache__
