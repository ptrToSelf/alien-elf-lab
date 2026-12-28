# 02: Equal-length x86-64 instruction slicer

**Note:** incomplete PoC. Hardcoding a couple of patch sites with `mprotect` does not harden a real program and can reduce security compared to an unmodified binary.

## Idea (`je <-> jmp` is just one example)

The general design is equal-length opcode substitution: replace any x86-64 instruction `I_runtime` of width `L` with a different valid instruction `I_static` of the exact same width `L` on disk, then XOR the bytes back at runtime. Keeping width `L` fixed preserves `RIP_next`, so no downstream addresses, branch targets, or PLT calls break.

`je <-> jmp` is only the concrete example wired into this PoC. The same pattern works across several x86-64 families:

| Family | Width | Static on disk (`I_static`) | Restored at runtime (`I_runtime`) | Effect on static disassembly |
| :--- | :---: | :--- | :--- | :--- |
| Short branch (`rel8`) | 2 B | `74 <r8>` (`je`) | `EB <r8>` (`jmp`) | Unconditional jump looks conditional (in PoC) |
| Near branch (`rel32`) | 6 B | `0F 84 <r32>` (`je`) | `90 E9 <r32>` (`nop; jmp`) | Long jump looks conditional, no `rel32` fixup (in PoC) |
| Branch polarity | 2 B / 6 B | `75 <r8>` (`jne`) / `7C` (`jl`) | `74 <r8>` (`je`) / `7D` (`jge`) | Flipped `if`/`else` CFG |
| ALU ops | 2 B | `01 C8` (`add %ecx,%eax`) | `29 C8` (`sub %ecx,%eax`) | Wrong arithmetic (`add`/`sub`, `xor`/`or`, `and`) |
| `cmovcc` / `setcc` | 3 B | `0F 44 C1` (`cmove`) | `0F 45 C1` (`cmovne`) | Inverted branchless predicate |
| Immediate constants | 5 B | `B8 <decoy32>` (`mov`) | `B8 <real32>` (`mov`) | Wrong constants in static analysis |

A full version would live in a compiler backend (for example an LLVM MachineIR pass) emitting an encrypted table of `(vaddr_offset, width, xor_mask)` entries across many instruction types. This folder isolates two branch sites (`74 <-> EB` and `0F 84 <-> 90 E9`) to test W^X page isolation and offset preservation.

## Why byte XOR replaces ASCII `"je" -> "jmp"` slicing

Compiled ELF binaries hold raw opcodes, not mnemonic text (`objdump` renders `je` and `jmp` from bytes). Inserting or removing bytes in `.text` shifts every following address and breaks `RIP`-relative operands. Equal-width byte patching avoids all relocation fixups:
- 2-byte short branch: `0x74 ^ 0x9F = 0xEB` (`<rel8>` untouched)
- 6-byte near branch: `{0x0F, 0x84} ^ {0x9F, 0x6D} = {0x90, 0xE9}` (`<rel32>` untouched; `3E E9` is skipped because Intel SDM Vol. 2A §2.1.1 reserves `0x3E` on direct `0xE9` and `objdump` prints `ds jmp`)

## Static vs runtime path

Both gates execute `mov $1, %eax; test %eax, %eax` right before the branch so `ZF == 0` is guaranteed. Without the runtime slicer, `je` never jumps and the gate returns `1`.

```mermaid
flowchart TD
    Entry["gate entry (endbr64)"] --> ZF["mov $1, %eax; test %eax, %eax (ZF = 0)"]
    ZF --> Site{"gate_short_site / gate_near_site"}
    Site -->|"static on disk: 74 / 0F 84 (je)"| Fail["falls through -> return 1"]
    Site -->|"restored in memory: EB / 90 E9 (jmp)"| Ok["jumps -> return 0 -> puts('Hello, world!')"]
```

On a tiny `hello` binary, `.text` fits inside a single 4 KiB page. Calling `mprotect(page, 4096, PROT_READ|PROT_WRITE)` on the page executing the slicer causes an immediate NX `SIGSEGV` on return from libc. Putting the gates in an aligned orphan section (`.gate_page`, `aligned(4096)`) keeps the patched page separate from `restore_gates()`:

```mermaid
stateDiagram-v2
    [*] --> RX_Static: loaded as R-X (74 / 0F 84)
    RX_Static --> RW_Patch: mprotect(gate_page, 4096, PROT_READ|PROT_WRITE)
    RW_Patch --> RX_Restored: XOR opcodes -> EB / 90 E9, mprotect(PROT_READ|PROT_EXEC)
    RX_Restored --> [*]: gates pass -> puts('Hello, world!') -> exit 0
```

## Disassembly (`objdump -d -j .gate_page`)

Baseline (`hello_baseline`):

```asm
000000000000200b <gate_short_site>:
    200b: eb 07                jmp    2014 <gate_short_site+0x9>
...
000000000000202b <gate_near_site>:
    202b: 90                   nop
    202c: e9 07 00 00 00       jmp    2038 <gate_near_site+0xd>
```

Static sliced (`hello_sliced_runtime` on disk):

```asm
000000000000200b <gate_short_site>:
    200b: 74 07                je     2014 <gate_short_site+0x9>
...
000000000000202b <gate_near_site>:
    202b: 0f 84 07 00 00 00    je     2038 <gate_near_site+0xd>
```

## Run

```bash
cd methods/02-opcode-slicer
make verify
```
