#!/usr/bin/env python3
"""Verification suite for Method 03 (Immutable PT_LOAD Invariant Binding)."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common"))
from elf_util import PF_W, PF_X, PT_LOAD, check_hardening_tools, parse_elf64

HERE = Path(__file__).resolve().parent


def run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, check=False, cwd=HERE)


def main() -> None:
    bound = HERE / "hello_invariant"
    base = HERE / "hello_baseline"
    check_hardening_tools(base)
    check_hardening_tools(bound)
    print("[03-inv PASS] Hardening: zero RWE, GNU_RELRO, non-exec stack, BIND_NOW, zero TEXTREL, CET (zero mprotect calls)")

    raw = bound.read_bytes()
    assert b"Hello, world!" not in raw, "Plaintext message found in bound ELF"

    # Run 5 times to confirm PIE/ASLR invariance across distinct load bases.
    for _ in range(5):
        r = run([str(bound)])
        assert r.returncode == 0 and r.stdout == "Hello, world!\n"
    print("[03-inv PASS] ASLR invariance verified across 5 runs -> 'Hello, world!' (rc=0)")

    with tempfile.TemporaryDirectory() as td:
        # Test 1: 1-bit flip in immutable .rodata anchor
        anchor = b"METHODS-IMMUTABLE-RODATA-ANCHOR"
        pos = raw.find(anchor)
        assert pos != -1
        t_ro = Path(td) / "tamper_rodata"
        mod_ro = bytearray(raw)
        mod_ro[pos] ^= 0x01
        t_ro.write_bytes(mod_ro)
        os.chmod(t_ro, 0o755)
        r1 = run([str(t_ro)])
        assert r1.returncode == 1 and r1.stdout == ""

        # Test 2: 1-bit flip inside immutable R-X PT_LOAD segment (trailing NOP/pad in .text)
        phdrs, _, _ = parse_elf64(raw)
        rx_ph = next(p for p in phdrs if p["p_type"] == PT_LOAD and (p["p_flags"] & PF_X) and not (p["p_flags"] & PF_W))
        # Flip the last byte of the R-X segment (safe non-executed tail padding or _fini tail)
        t_rx = Path(td) / "tamper_text"
        mod_rx = bytearray(raw)
        mod_rx[rx_ph["p_offset"] + rx_ph["p_filesz"] - 1] ^= 0x01
        t_rx.write_bytes(mod_rx)
        os.chmod(t_rx, 0o755)
        r2 = run([str(t_rx)])
        assert r2.returncode == 1 and r2.stdout == ""

    print("[03-inv PASS] Tamper detection: 1-bit .rodata flip (rc=1) and 1-bit R-X PT_LOAD flip (rc=1) fail closed")


if __name__ == "__main__":
    main()
