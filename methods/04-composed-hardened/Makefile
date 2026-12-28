CC      := gcc
COMMON  := ../../common
CFLAGS  := -O2 -fPIE -pie -fstack-protector-strong -Wl,-z,relro,-z,now -Wall -Wextra -I$(COMMON)
ORACLE  := frames

TARGETS := hello hello_composed_raw \
           hello_naive_ep1 hello_sparse_ep1 hello_sparse_ep2 hello_cache_ep1

.PHONY: all frames build verify clean

all: build

frames:
	python3 ../01-cloudflare-lavarand/lava_oracle.py --dir frames --epochs 1 2

hello: hello.c
	$(CC) $(CFLAGS) hello.c -o hello

hello_composed_raw: hello.c slicer_runtime.c slicer_runtime.h $(COMMON)/crypto_min.c $(COMMON)/crypto_min.h
	$(CC) $(CFLAGS) -DENABLE_COMPOSED hello.c slicer_runtime.c $(COMMON)/crypto_min.c -o hello_composed_raw

build: frames hello hello_composed_raw
	python3 build_composed.py --input hello_composed_raw --output hello_naive_ep1 --mode naive --epoch 1 --oracle-dir $(ORACLE)
	python3 build_composed.py --input hello_composed_raw --output hello_sparse_ep1 --mode sparse64 --epoch 1 --oracle-dir $(ORACLE)
	python3 build_composed.py --input hello_composed_raw --output hello_sparse_ep2 --mode sparse64 --epoch 2 --oracle-dir $(ORACLE)
	python3 build_composed.py --input hello_composed_raw --output hello_cache_ep1 --mode epoch_cache --epoch 1 --oracle-dir $(ORACLE)

verify: build
	python3 verify.py

clean:
	rm -f $(TARGETS)
	rm -rf frames __pycache__
