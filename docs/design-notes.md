# Design notes: ideas kept vs dropped

Engineering trade-off log for the ELF/x86-64 protection techniques evaluated on `x86_64` Linux (`gcc 13.3.0`, `glibc 2.39`, `-O2 -fPIE -pie -fstack-protector-strong -Wl,-z,relro,-z,now`, Intel CET `IBT`+`SHSTK`, strict W^X).

## Overview

```mermaid
flowchart TD
    Pool["9 Evaluated ELF / x86-64 Designs"] --> Audit["Tested against objdump -d, glibc 2.39,<br/>PIE/ASLR, CET, full RELRO, strict W^X"]

    Audit --> K1["Kept: PF_W==0 PT_LOAD SHA-256 binding<br/>(methods/03)"]
    Audit --> K2["Kept: Salt-indexed 64x64 B sparse sampling<br/>(methods/01)"]
    Audit --> K3["Kept: Equal-length 74/EB and 0F 84/90 E9<br/>(methods/02)"]
    Audit --> D1["Deferred: /dev/shm seqlock epoch ring<br/>(C11 -O2 atomic UB, crash hang, 1777 dir risks)"]
    Audit --> R1["Dropped: memfd dual-map RW+RX aliasing<br/>(breaks W^X, PIE RIP-rel, SMC cpuid, memfd_noexec)"]
    Audit --> R2["Dropped: IFUNC (IRELATIVE) + RELRO<br/>(runs before __libc_early_init & GOT relocation)"]
    Audit --> R3["Dropped: e_shoff=0 & DT_RELR<br/>(breaks objdump -d; DT_RELR is size-only)"]
    Audit --> R4["Dropped: 0F 84 EB phase shift, 3E E9, 85 C0<br/>(-1.74 GiB rel32 / reserved prefix / not je)"]
```

## Evaluation table

| # | Design | `objdump -d` | `glibc 2.39` | PIE / ASLR | CET | W^X | Outcome & technical reason |
| :-: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| 1 | `dl_iterate_phdr` `PF_W==0` `PT_LOAD` hash | ok | ok | ok (`PF_W==0`) | ok | ok | Kept ([03](../methods/03-ptload-invariant-binding/README.md)). Must skip `PF_W` segments (`.dynamic`/`.got` are mutated by `ld.so` under ASLR) and hash exact `p_filesz` bytes. |
| 2 | Salt-indexed sparse frame sampling (`64 x 64 B`) | ok | ok | ok | ok | ok | Kept ([01](../methods/01-cloudflare-lavarand/README.md)). Cuts frame I/O 2,048x (75x-85x speedup) using power-of-two bitmasking (`& 0x1FFFF`) with per-binary salt isolation. |
| 3 | Equal-length `74`/`EB` and `0F 84`/`90 E9` | ok | ok | ok | ok | ok | Kept ([02](../methods/02-opcode-slicer/README.md)). Needs deterministic `ZF == 0` setup and a separate 4 KiB `.gate_page` so `mprotect(RW)` does not NX-fault the patcher. |
| 4 | Lock-free `/dev/shm` seqlock ring | ok | ok | ok | ok | ok | Deferred. Non-atomic struct copies under `gcc -O2` are C11 data-race UB; a dead writer with odd `seq` hangs readers without a retry cap; `/dev/shm` (`1777`) needs `O_NOFOLLOW` + owner checks; every binary in an epoch shares one digest. Replaced with atomic 56 B `.digest` cache files. |
| 5 | `memfd_create` dual-map (`RW` + `RX`) | ok | `memfd_noexec` risk | breaks w/o `MAP_FIXED` | ok | fails | Dropped. Aliasing one physical page as concurrently `RW` and `RX` defeats W^X; cross-VA code modification requires `cpuid` serialization (Intel SDM Vol. 3A §8.1.3). |
| 6 | `userfaultfd` 1-page working set | ok | kernel-gated | ok | ok | ok | Dropped. `vm.unprivileged_userfaultfd = 0` on this host; non-portable for unprivileged binaries. |
| 7 | `R_X86_64_IRELATIVE` (IFUNC) + `GNU_RELRO` | ok | unsafe | GOT-order crash | needs `endbr64` | ok | Dropped. `ld.so` runs IFUNC resolvers before `_dl_protect_relro()` and `__libc_early_init()`; libc I/O and `-fstack-protector-strong` (`__stack_chk_fail@PLT`) can jump through unrelocated GOT slots. |
| 8 | Sectionless (`e_shoff = 0`) + `DT_RELR` | broken | ok | ok | ok | ok | Dropped. Zeroing `e_shoff` breaks `objdump -d` (`libbfd` prints zero instructions) while `PT_LOAD` tools ignore section headers; `DT_RELR` only trims ~100-200 B. |
| 9 | Phase shift (`0F 84 EB <d> 90 90`), `3E E9`, `85 C0` | broken | ok | bad target | reserved prefix | ok | Dropped. `0F 84 EB <d> 90 90` decodes to a `-1.74 GiB` out-of-image `rel32` and off-by-two displacement; `0x3E` is reserved on direct `0xE9` (Intel SDM Vol. 2A §2.1.1); `85 C0` is not `je` on disk. |
