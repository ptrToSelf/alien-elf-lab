#!/usr/bin/env python3
"""Verification suite for Method 02 (Equal-Length x86-64 Opcode Slicer)."""

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common"))
from elf_util import check_hardening_tools

HERE = Path(__file__).resolve().parent


def run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, check=False, cwd=HERE)


def assert_disasm(binary: Path, patterns: list[tuple[str, str]]) -> str:
    od = run(["objdump", "-d", "-j", ".gate_page", str(binary)])
    assert od.returncode == 0
    for hex_pat, mnem in patterns:
        if not any(hex_pat in line and mnem in line for line in od.stdout.splitlines()):
            raise AssertionError(f"Missing '{hex_pat} ... {mnem}' in {binary.name}:\n{od.stdout}")
    return od.stdout


def main() -> None:
    bins = [
        HERE / "hello_baseline",
        HERE / "hello_sliced_static",
        HERE / "hello_sliced_runtime",
    ]
    for b in bins:
        check_hardening_tools(b)
    print("[02-slicer PASS] Hardening: zero RWE, GNU_RELRO, non-exec stack, BIND_NOW, zero TEXTREL, CET")

    assert_disasm(HERE / "hello_baseline", [("eb 07", "jmp"), ("e9 07 00 00 00", "jmp")])
    assert_disasm(HERE / "hello_sliced_static", [("74 07", "je"), ("0f 84 07 00 00 00", "je")])
    assert_disasm(HERE / "hello_sliced_runtime", [("74 07", "je"), ("0f 84 07 00 00 00", "je")])
    print("[02-slicer PASS] Disassembly: baseline=EB / 90 E9 (jmp); sliced=74 / 0F 84 (je)")

    r_base = run([str(HERE / "hello_baseline")])
    assert r_base.returncode == 0 and r_base.stdout == "Hello, world!\n"

    r_stat = run([str(HERE / "hello_sliced_static")])
    assert r_stat.returncode == 1 and r_stat.stdout == ""

    r_nosl = run([str(HERE / "hello_sliced_runtime"), "--no-slice"])
    assert r_nosl.returncode == 1 and r_nosl.stdout == ""

    r_run = run([str(HERE / "hello_sliced_runtime")])
    assert r_run.returncode == 0 and r_run.stdout == "Hello, world!\n"
    print("[02-slicer PASS] Execution: static/no-slice fail closed (rc=1); runtime slicer restores jmp (rc=0)")


if __name__ == "__main__":
    main()
