# alien-elf-lab

Experimental Linux x86-64 PIE ELF protection ideas, each tested in its own folder against a plain `puts("Hello, world!")` binary.

**Note:** these are incomplete PoCs, not finished designs. Running partial prototypes like this in real software can make security worse than a stock hardened build (extra `mprotect` paths, custom unaudited SHA-256/ChaCha20, local unauthenticated files, single patch sites). Everything here runs locally with zero network calls.

## Layout

```mermaid
flowchart TB
    Common["common/<br/>crypto_min.{h,c}, elf_util.py"]
    M1["01-cloudflare-lavarand<br/>dynamic frame entropy + ChaCha20"]
    M2["02-opcode-slicer<br/>equal-length x86-64 opcode swapping"]
    M3["03-ptload-invariant-binding<br/>dl_iterate_phdr PF_W==0 hash key"]
    M4["04-composed-hardened<br/>01 + 02 + 03 combined"]
    Notes["docs/design-notes.md<br/>kept vs dropped ELF/ISA ideas"]

    Common --> M1
    Common --> M3
    Common --> M4
    M1 --> M4
    M2 --> M4
    M3 --> M4
    Notes -.-> M1
    Notes -.-> M2
    Notes -.-> M3
```

## Methods

| Path | What it tests | Runtime `mprotect` | Writeup |
| :--- | :--- | :---: | :--- |
| [`methods/01-cloudflare-lavarand`](methods/01-cloudflare-lavarand/) | Encrypt `.lava_page` code + `puts()` string using a local 8 MiB lava-lamp frame simulator with rolling TTL eviction (`--max-active`). Compares full-frame hash vs 64x64 B sparse sampling vs 56 B digest cache. | `RX -> RW -> RX` (isolated page) | [README.md](methods/01-cloudflare-lavarand/README.md) |
| [`methods/02-opcode-slicer`](methods/02-opcode-slicer/) | General equal-length x86-64 instruction substitution design, demonstrated with 2 B (`74`/`EB`) and 6 B (`0F 84`/`90 E9`) `je`/`jmp` gates. | `RX -> RW -> RX` (isolated page) | [README.md](methods/02-opcode-slicer/README.md) |
| [`methods/03-ptload-invariant-binding`](methods/03-ptload-invariant-binding/) | Derive the decryption key from SHA-256 over immutable (`PF_W == 0`) `PT_LOAD` segments via `dl_iterate_phdr`. A 1-bit static edit in `.rodata` or `.text` fails closed. | none | [README.md](methods/03-ptload-invariant-binding/README.md) |
| [`methods/04-composed-hardened`](methods/04-composed-hardened/) | Combines 01 + 02 + 03 on one binary. | `RX -> RW -> RX` (isolated page) | [README.md](methods/04-composed-hardened/README.md) |
| [`docs/design-notes.md`](docs/design-notes.md) | Notes on 9 ELF/x86-64 ideas tried or evaluated, including why `memfd` aliasing, `IFUNC`, `e_shoff=0`, and `3E E9` were dropped. | n/a | [design-notes.md](docs/design-notes.md) |

## Build and verify

```bash
make clean && make verify
```

Every binary in all four folders is compiled with:

```bash
gcc -O2 -fPIE -pie -fstack-protector-strong -Wl,-z,relro,-z,now -Wall -Wextra
```

`make verify` checks `readelf -W -l`/`-d`/`-n` (zero `RWE` segments, `GNU_RELRO`, non-exec `GNU_STACK`, `BIND_NOW`, zero `TEXTREL`, CET `IBT`+`SHSTK`), `objdump -d`, zero leaked key bytes, tamper/eviction failure paths, and local startup latency.


Does it contain AI Slop: yes, because i can't keep writing a implementation layers from my brainstorm, and keep them fast to make, this may change soon.
Is this actually unique: not sure, quite/maybe yes.
