#!/usr/bin/env python3
"""
Offline equal-length x86-64 opcode slicer.

Rewrites both branch sites on disk without altering instruction length or offsets:
  - gate_short_site (2 B): 0xEB <rel8>      -> 0x74 <rel8>
  - gate_near_site  (6 B): 0x90 0xE9 <rel32> -> 0x0F 0x84 <rel32>
"""

import argparse
import hashlib
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common"))
from elf_util import parse_elf64, vaddr_to_offset, verify_hardening


def main() -> None:
    parser = argparse.ArgumentParser(description="Static x86-64 equal-length opcode slicer")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    raw = args.input.read_bytes()
    phdrs, _shdrs, syms = parse_elf64(raw)
    verify_hardening(raw, phdrs)

    short_va, _ = syms["gate_short_site"]
    near_va, _ = syms["gate_near_site"]
    short_off = vaddr_to_offset(phdrs, short_va, 2)
    near_off = vaddr_to_offset(phdrs, near_va, 6)

    buf = bytearray(raw)
    if buf[short_off] != 0xEB:
        raise ValueError(f"Expected 0xEB at gate_short_site, got {buf[short_off]:#x}")
    if buf[near_off : near_off + 2] != b"\x90\xe9":
        raise ValueError(f"Expected 90 E9 at gate_near_site, got {buf[near_off:near_off+2].hex()}")

    buf[short_off] = 0x74
    buf[near_off : near_off + 2] = b"\x0f\x84"

    out = bytes(buf)
    args.output.write_bytes(out)
    os.chmod(args.output, 0o755)
    print(
        f"Sliced {args.output.name}: short@{short_va:#x} (EB->74), "
        f"near@{near_va:#x} (90 E9->0F 84), sha256={hashlib.sha256(out).hexdigest()[:16]}..."
    )


if __name__ == "__main__":
    main()
