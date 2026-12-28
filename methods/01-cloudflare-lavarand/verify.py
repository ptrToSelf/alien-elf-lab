#!/usr/bin/env python3
"""Verification and latency benchmark suite for Method 01 (Cloudflare LavaRand-style entropy)."""

import hashlib
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common"))
from elf_util import assert_zero_key_leak, check_hardening_tools, parse_elf64, vaddr_to_offset
from lava_build import LAVA_META_FMT, LAVA_META_SIZE, derive_frame_entropy

HERE = Path(__file__).resolve().parent
FRAMES = HERE / "frames"


def run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, check=False, cwd=HERE)


def verify_zero_key(binary: Path, mode: str) -> None:
    raw = binary.read_bytes()
    phdrs, _, syms = parse_elf64(raw)
    meta_va, _ = syms["g_lava_meta"]
    off = vaddr_to_offset(phdrs, meta_va, LAVA_META_SIZE)
    _m, _v, _md, epoch_id, _cl, _ml, salt, _n, _tag = struct.unpack_from(LAVA_META_FMT, raw, off)
    fe = derive_frame_entropy(FRAMES, mode, epoch_id, salt)
    key = hashlib.sha256(b"LAVA-KDF-V1" + struct.pack("<Q", epoch_id) + salt + fe).digest()
    assert_zero_key_leak(raw, [key, fe])
    assert b"Hello, world!" not in raw, f"Plaintext string found in {binary.name}"


def bench(binary: Path, runs: int) -> dict:
    for _ in range(5):
        r = run([str(binary)])
        assert r.returncode == 0 and r.stdout == "Hello, world!\n"
    times = []
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        r = run([str(binary)])
        t1 = time.perf_counter_ns()
        assert r.returncode == 0 and r.stdout == "Hello, world!\n"
        times.append((t1 - t0) / 1e6)
    times.sort()
    return {
        "name": binary.name,
        "size": binary.stat().st_size,
        "med": statistics.median(times),
        "mean": statistics.mean(times),
        "p95": times[min(len(times) - 1, int(0.95 * len(times)))],
    }


def main() -> None:
    artifacts = [
        HERE / "hello_baseline",
        HERE / "hello_lava_naive_ep1",
        HERE / "hello_lava_sparse_ep1",
        HERE / "hello_lava_sparse_ep2",
        HERE / "hello_lava_cache_ep1",
    ]
    for a in artifacts:
        check_hardening_tools(a)
    print("[01-lava PASS] Hardening: zero RWE, GNU_RELRO, non-exec stack, BIND_NOW, zero TEXTREL, CET")

    for name, mode in [
        ("hello_lava_naive_ep1", "naive"),
        ("hello_lava_sparse_ep1", "sparse64"),
        ("hello_lava_sparse_ep2", "sparse64"),
        ("hello_lava_cache_ep1", "epoch_cache"),
    ]:
        verify_zero_key(HERE / name, mode)

    h1 = hashlib.sha256((HERE / "hello_lava_sparse_ep1").read_bytes()).hexdigest()
    h2 = hashlib.sha256((HERE / "hello_lava_sparse_ep2").read_bytes()).hexdigest()
    assert h1 != h2
    print(f"[01-lava PASS] Zero static keys, zero plaintext string on disk, distinct epoch hashes ({h1[:12]} vs {h2[:12]})")

    assert run([str(HERE / "hello_lava_sparse_ep1"), "--no-decrypt"]).returncode == 1
    assert run([str(HERE / "hello_lava_sparse_ep1"), "--oracle-dir", "/nonexistent"]).returncode == 1
    with tempfile.TemporaryDirectory() as td:
        wrong = Path(td) / "wrong"
        wrong.mkdir()
        shutil.copy2(FRAMES / "epoch_2.frame", wrong / "epoch_1.frame")
        r = run([str(HERE / "hello_lava_sparse_ep1"), "--oracle-dir", str(wrong)])
        assert r.returncode == 1 and r.stdout == ""

        # Volatile ring-window eviction test: rotate to epoch 3 with max-active=2 -> epoch 1 expires.
        ring = Path(td) / "ring"
        shutil.copytree(FRAMES, ring)
        rot = run(["python3", "lava_oracle.py", "--dir", str(ring), "--epochs", "3", "--max-active", "2"])
        assert rot.returncode == 0
        assert not (ring / "epoch_1.frame").exists(), "Expected epoch 1 frame to be evicted"
        assert run([str(HERE / "hello_lava_sparse_ep1"), "--oracle-dir", str(ring)]).returncode == 1
        r_ep2 = run([str(HERE / "hello_lava_sparse_ep2"), "--oracle-dir", str(ring)])
        assert r_ep2.returncode == 0 and r_ep2.stdout == "Hello, world!\n"
        ep3_bin = Path(td) / "hello_lava_sparse_ep3"
        b3 = run([
            "python3", "lava_build.py", "--input", "hello_lava_raw",
            "--output", str(ep3_bin), "--mode", "sparse64", "--epoch", "3",
            "--oracle-dir", str(ring),
        ])
        assert b3.returncode == 0
        r_ep3 = run([str(ep3_bin), "--oracle-dir", str(ring)])
        assert r_ep3.returncode == 0 and r_ep3.stdout == "Hello, world!\n"
    print("[01-lava PASS] Fail-closed & volatile ring eviction verified (epoch 1 expired -> rc=1; epoch 2 & 3 -> rc=0)")

    rows = [
        bench(HERE / "hello_baseline", 200),
        bench(HERE / "hello_lava_naive_ep1", 40),
        bench(HERE / "hello_lava_sparse_ep1", 200),
        bench(HERE / "hello_lava_cache_ep1", 200),
    ]
    base_sz = rows[0]["size"]
    naive_med = rows[1]["med"]
    print(f"{'Artifact':<24} {'Size (B)':>9} {'Delta':>8} {'Median(ms)':>11} {'Mean(ms)':>10} {'p95(ms)':>9} {'vs Naive':>9}")
    for row in rows:
        print(
            f"{row['name']:<24} {row['size']:>9d} {row['size']-base_sz:>+8d} "
            f"{row['med']:>11.3f} {row['mean']:>10.3f} {row['p95']:>9.3f} {naive_med/row['med']:>8.2f}x"
        )


if __name__ == "__main__":
    main()
