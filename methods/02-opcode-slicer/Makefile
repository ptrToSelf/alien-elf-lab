CC      := gcc
CFLAGS  := -O2 -fPIE -pie -fstack-protector-strong -Wl,-z,relro,-z,now -Wall -Wextra

TARGETS := hello_baseline hello_runtime_raw hello_sliced_static hello_sliced_runtime

.PHONY: all build verify clean

all: build

hello_baseline: hello_slicer.c
	$(CC) $(CFLAGS) hello_slicer.c -o hello_baseline

hello_runtime_raw: hello_slicer.c
	$(CC) $(CFLAGS) -DENABLE_RUNTIME_SLICER hello_slicer.c -o hello_runtime_raw

build: hello_baseline hello_runtime_raw
	python3 slice_elf.py --input hello_baseline --output hello_sliced_static
	python3 slice_elf.py --input hello_runtime_raw --output hello_sliced_runtime

verify: build
	python3 verify.py

clean:
	rm -f $(TARGETS)
	rm -rf __pycache__
