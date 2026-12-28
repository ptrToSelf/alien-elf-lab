CC      := gcc
COMMON  := ../../common
CFLAGS  := -O2 -fPIE -pie -fstack-protector-strong -Wl,-z,relro,-z,now -Wall -Wextra -I$(COMMON)

TARGETS := hello_baseline hello_lava_raw \
           hello_lava_naive_ep1 hello_lava_sparse_ep1 hello_lava_sparse_ep2 hello_lava_cache_ep1

.PHONY: all frames build verify clean

all: build

frames:
	python3 lava_oracle.py --dir frames --epochs 1 2

hello_baseline: hello_lava.c
	$(CC) $(CFLAGS) hello_lava.c -o hello_baseline

hello_lava_raw: hello_lava.c $(COMMON)/crypto_min.c $(COMMON)/crypto_min.h
	$(CC) $(CFLAGS) -DLAVA_PROTECT hello_lava.c $(COMMON)/crypto_min.c -o hello_lava_raw

build: frames hello_baseline hello_lava_raw
	python3 lava_build.py --input hello_lava_raw --output hello_lava_naive_ep1 --mode naive --epoch 1
	python3 lava_build.py --input hello_lava_raw --output hello_lava_sparse_ep1 --mode sparse64 --epoch 1
	python3 lava_build.py --input hello_lava_raw --output hello_lava_sparse_ep2 --mode sparse64 --epoch 2
	python3 lava_build.py --input hello_lava_raw --output hello_lava_cache_ep1 --mode epoch_cache --epoch 1

verify: build
	python3 verify.py

clean:
	rm -f $(TARGETS)
	rm -rf frames __pycache__
