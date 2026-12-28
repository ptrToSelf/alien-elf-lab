CC      := gcc
COMMON  := ../../common
CFLAGS  := -O2 -fPIE -pie -fstack-protector-strong -Wl,-z,relro,-z,now -Wall -Wextra -I$(COMMON)

TARGETS := hello_baseline hello_invariant_raw hello_invariant

.PHONY: all build verify clean

all: build

hello_baseline: hello_invariant.c
	$(CC) $(CFLAGS) hello_invariant.c -o hello_baseline

hello_invariant_raw: hello_invariant.c $(COMMON)/crypto_min.c $(COMMON)/crypto_min.h
	$(CC) $(CFLAGS) -DINVARIANT_BIND hello_invariant.c $(COMMON)/crypto_min.c -o hello_invariant_raw

build: hello_baseline hello_invariant_raw
	python3 bind_elf.py --input hello_invariant_raw --output hello_invariant

verify: build
	python3 verify.py

clean:
	rm -f $(TARGETS)
	rm -rf __pycache__
