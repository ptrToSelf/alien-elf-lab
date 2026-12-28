# 01: Cloudflare LavaRand-style dynamic entropy

**Note:** incomplete PoC. Using this as-is can make security worse than a normal hardened binary (custom unaudited crypto, `mprotect` on code pages, local unauthenticated oracle files).

This folder tests encrypting an executable code slice (`.lava_page`, 24 bytes) and the `"Hello, world!"` string with RFC 8439 ChaCha20 keys derived from external video-frame entropy. No static key bytes and no plaintext string live on disk.

## Static files vs volatile frames

Writing `epoch_1.frame` to disk once and reusing it across runs is not volatile: every run pulls the same static file until it gets rotated out.

There is an inherent constraint here. If a binary is encrypted offline at build time `T0` and executed later at `T1`, the runtime still needs a way to reconstruct the entropy from `epoch(T0)`. Zero-retention live camera frames (discarded immediately after capture) can only drive runtime session masking or require a live server that re-encrypts binaries on download against a short-TTL volatile RAM ring buffer.

To approximate that offline with zero network calls, [`lava_oracle.py`](lava_oracle.py) generates 8 MiB simulated lava-lamp sensor frames (drifting 2D thermal blob fields mixed with shot noise) and supports `--max-active <N>` to zero-overwrite and unlink expired epochs. `verify.py` rotates a 2-slot ring from epochs 1-2 to epoch 3 and checks that the epoch 1 binary permanently fails (`rc=1`) while epochs 2 and 3 still run (`rc=0`).

## Flow

```mermaid
sequenceDiagram
    participant Oracle as lava_oracle.py (8 MiB frames)
    participant Build as lava_build.py
    participant ELF as Hardened PIE ELF
    participant Run as hello_lava.c

    Oracle-->>Build: epoch_id frame (full / 64x64 B sparse / 56 B digest)
    Build->>Build: kdf_key = SHA-256(domain || epoch_id || salt || frame_entropy)
    Build->>ELF: ChaCha20 encrypt .lava_page + msg; store public metadata only
    Build->>Build: Check 0 key bytes & 0 plaintext string in ELF; drop key
    Build->>ELF: ChaCha20 encrypt .lava_page + msg, store public metadata only
    Build->>Build: Check 0 key bytes & 0 plaintext string in ELF, drop key
    Run->>ELF: Volatile-read .rodata.lava_meta
    Run->>Oracle: Fetch epoch_id (O_RDONLY|O_NOFOLLOW + fstat size check)
    Run->>Run: Re-derive kdf_key, verify auth_tag (ct_memcmp)
    Run->>ELF: mprotect(RX->RW) -> decrypt .lava_page -> explicit_bzero -> mprotect(RW->RX)
    Run->>ELF: Call lava_exec_puts(puts, msg_buf) -> explicit_bzero(msg_buf)
```

## Fixing the startup overhead

Reading and hashing a full 8 MiB raw frame on every `execve` takes ~30 ms, ~100x slower than bare `puts()`. Two changes bring startup back to sub-millisecond:

```mermaid
flowchart LR
    F["8 MiB Raw Frame"] --> M1["naive: full 8 MiB SHA-256<br/>29.952 ms median"]
    F --> M2["sparse64: ChaCha20(salt) -> 64 x 64 B pread<br/>0.374 ms median (80x faster)"]
    F --> C["out-of-band collector<br/>hashes frame once per epoch"] --> M3["epoch_cache: single 56 B pread<br/>0.326 ms median (92x faster)"]
```

- `sparse64`: expands 64 `uint32_t` chunk indices from `ChaCha20(key=salt)` masked with `& (131072 - 1)` (power-of-two chunk count, no modulo bias) and reads `64 x 64 B = 4 KiB` instead of 8 MiB. Different binaries in the same epoch have different salts, so they sample different 4 KiB slices.
- `epoch_cache`: moves full-frame hashing out of the hot path into a collector that writes a 56-byte `LAVACCH1 || epoch_id || ts_ns || sha256` record atomically via temp file + `fsync` + `os.replace`.

## Benchmarks (`make verify`)

End-to-end process launch (`execve` + `ld.so` + decrypt + `puts`) on `x86_64` Linux (`gcc 13.3.0`, `glibc 2.39`), 5 warmups + 200 runs (40 runs for `naive`):

| Artifact | Size (B) | Delta | Median (ms) | Mean (ms) | p95 (ms) | vs Naive |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `hello_baseline` | 15,968 | +0 B | 0.313 | 0.320 | 0.374 | 95.56x |
| `hello_lava_naive_ep1` | 25,520 | +9,552 B | 29.952 | 30.483 | 32.809 | 1.00x |
| `hello_lava_sparse_ep1` | 25,520 | +9,552 B | 0.374 | 0.378 | 0.439 | 80.07x |
| `hello_lava_cache_ep1` | 25,520 | +9,552 B | 0.326 | 0.331 | 0.381 | 92.01x |

## Disassembly before and after (`objdump -d -j .lava_page`)

Plain `hello_lava_raw`:

```asm
0000000000003000 <lava_exec_puts>:
    3000: f3 0f 1e fa    endbr64
    3004: 48 83 ec 08    sub    $0x8,%rsp
    3008: 48 89 f8       mov    %rdi,%rax
    300b: 48 89 f7       mov    %rsi,%rdi
    300e: ff d0          call   *%rax
    3010: 48 83 c4 08    add    $0x8,%rsp
    3014: c1 e8 1f       shr    $0x1f,%eax
    3017: c3             ret
```

Encrypted `hello_lava_sparse_ep1` on disk (ChaCha20 ciphertext, different bytes per epoch):

```asm
0000000000003000 <lava_exec_puts>:
    3000: 04 2d          add    $0x2d,%al
    3002: 2d e5 9a 49 c5 sub    $0xc5499ae5,%eax
    3007: 46 de 00       rex.RX fiadds (%rax)
    300a: f4             hlt
    300b: 75 58          jne    3065 <_fini+0x4d>
```

## Run

```bash
cd methods/01-cloudflare-lavarand
make verify
```
