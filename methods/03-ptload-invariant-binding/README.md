# 03: Immutable `PT_LOAD` SHA-256 key binding

**Note:** incomplete PoC. On its own, anyone with disk access can compute the same `PT_LOAD` SHA-256 offline, and it does not cover writable `PF_W` segments or `LD_PRELOAD`. Deploying this alone can give a false sense of security.

Derives the ChaCha20 decryption key directly from the SHA-256 of every immutable (`PF_W == 0`) `PT_LOAD` segment of the running PIE binary via `dl_iterate_phdr`. Instead of an `if (tampered) exit(1)` check that can be patched out, a 1-bit static modification anywhere in `Elf64_Ehdr`, `Elf64_Phdr`, `.plt`, `.text`, or `.rodata` changes the derived key and fails closed. Requires zero `mprotect` calls.

## Handling PIE and ASLR without hash mismatches

Under `-fPIE -pie`, `ld.so` mutates `PF_W` segments at load time: `.dynamic` `d_ptr` values are rebased in-place (with no `.rela` entries pointing at them), `.got`/`.data` get randomized ASLR addresses, and `p_memsz` includes zeroed `.bss` beyond `p_filesz`.

To make the offline build hash match the runtime memory hash on every ASLR run:
1. Filter `dl_iterate_phdr` strictly to the main executable (`info->dlpi_name[0] == '\0'`).
2. Skip any segment with `(p_flags & PF_W) != 0`.
3. Hash `(p_vaddr, p_filesz)` followed by exact `p_filesz` bytes, substituting zeros for `g_inv_meta` and `g_inv_msg_ct`.

```mermaid
flowchart LR
    subgraph Mem["Loaded PIE (dl_iterate_phdr)"]
        S0["PT_LOAD 0 (R)<br/>Ehdr, Phdr, .dynsym, .rela.*"]
        S1["PT_LOAD 1 (R E)<br/>.plt, .text, .fini"]
        S2["PT_LOAD 2 (R)<br/>.rodata (meta & msg zeroed)"]
        S3["PT_LOAD 3 (RW)<br/>.dynamic, .got, .data, .bss<br/>skipped (ASLR-mutated)"]
    end

    S0 --> H["SHA-256(domain || vaddr || filesz || bytes)"]
    S1 --> H
    S2 --> H
    H --> KDF["kdf_key = SHA-256('INV-KDF-V1' || salt || elf_hash)"]
    KDF --> Tag{"ct_memcmp(expected_tag, auth_tag)"}
    Tag -->|match| Ok["ChaCha20 decrypt msg -> explicit_bzero -> puts('Hello, world!')"]
    Tag -->|mismatch| Fail["explicit_bzero -> exit 1"]
```

## Boundaries

- Detects 1-bit static or runtime edits inside `PF_W == 0` segments (`verify.py` tests both a 1-bit `.rodata` flip and a 1-bit `R-X` `PT_LOAD` flip, plus 5 ASLR runs).
- Does not detect edits restricted to `PF_W` segments (`.dynamic`, `.got`, `.init_array`) or `LD_PRELOAD`. Pairing with external entropy (Method 01) prevents offline key recomputation from the ELF file alone.

## Run

```bash
cd methods/03-ptload-invariant-binding
make verify
```
