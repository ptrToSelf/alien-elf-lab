#!/usr/bin/env python3
"""Composes Method 01 (LavaRand) + Method 02 (Opcode Slicer) + Method 03 (PT_LOAD Binding)."""

import argparse
import hashlib
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common"))
from elf_util import (
    assert_zero_key_leak,
    chacha20_block,
    compute_ro_ptload_hash,
    parse_elf64,
    vaddr_to_offset,
    verify_hardening,
)

METHODS_META_MAGIC = 0x4D4554484F445331
METHODS_META_VERSION = 1
METHODS_META_FMT = "<QIIQ32s12sBB2s32s"
METHODS_META_SIZE = struct.calcsize(METHODS_META_FMT)
FRAME_SIZE = 8 * 1024 * 1024
SPARSE_CHUNKS = 64
CHUNK_SIZE = 64
DIGEST_MAGIC = b"LAVACCH1"
MODE_MAP = {"naive": 1, "sparse64": 2, "epoch_cache": 3}


def derive_frame_entropy(oracle_dir: Path, mode: str, epoch_id: int, salt: bytes) -> bytes:
    if mode == "naive":
        raw = (oracle_dir / f"epoch_{epoch_id}.frame").read_bytes()
        if len(raw) != FRAME_SIZE:
            raise ValueError(f"Expected {FRAME_SIZE} B frame")
        return hashlib.sha256(raw).digest()
    if mode == "sparse64":
        frame_path = oracle_dir / f"epoch_{epoch_id}.frame"
        if frame_path.stat().st_size != FRAME_SIZE:
            raise ValueError(f"Expected {FRAME_SIZE} B frame")
        mask = (FRAME_SIZE // CHUNK_SIZE) - 1
        idx_nonce = struct.pack("<Q4s", epoch_id, b"SP64")
        idx_bytes = b"".join(chacha20_block(salt, blk, idx_nonce) for blk in range(4))
        h = hashlib.sha256(b"METHODS-SPARSE-V1" + struct.pack("<Q", epoch_id) + salt)
        with open(frame_path, "rb") as f:
            for i in range(SPARSE_CHUNKS):
                idx = struct.unpack_from("<I", idx_bytes, i * 4)[0] & mask
                f.seek(idx * CHUNK_SIZE)
                chunk = f.read(CHUNK_SIZE)
                if len(chunk) != CHUNK_SIZE:
                    raise IOError("Short read on frame")
                h.update(struct.pack("<I", idx))
                h.update(chunk)
        return h.digest()
    if mode == "epoch_cache":
        rec = (oracle_dir / f"epoch_{epoch_id}.digest").read_bytes()
        if len(rec) != 56:
            raise ValueError("Expected 56 B digest record")
        magic, rec_ep, _ts = struct.unpack_from("<8sQQ", rec, 0)
        if magic != DIGEST_MAGIC or rec_ep != epoch_id:
            raise ValueError("Digest magic/epoch mismatch")
        return rec[24:56]
    raise ValueError(f"Unknown mode: {mode}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Composed ELF hardening builder")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mode", choices=list(MODE_MAP.keys()), default="sparse64")
    parser.add_argument("--epoch", type=int, default=1)
    parser.add_argument("--oracle-dir", type=Path, default=Path("frames"))
    args = parser.parse_args()

    raw = args.input.read_bytes()
    phdrs, _shdrs, syms = parse_elf64(raw)
    verify_hardening(raw, phdrs)

    gate_va, _ = syms["gate_branch_site"]
    meta_va, meta_len = syms["g_methods_meta"]
    slicer_va, _ = syms["slicer_unlock_gate"]
    if (gate_va >> 12) == (slicer_va >> 12):
        raise ValueError("Page isolation violation")
    if meta_len != METHODS_META_SIZE:
        raise ValueError(f"g_methods_meta size mismatch: {meta_len} vs {METHODS_META_SIZE}")

    gate_off = vaddr_to_offset(phdrs, gate_va, 2)
    meta_off = vaddr_to_offset(phdrs, meta_va, meta_len)
    buf = bytearray(raw)
    if buf[gate_off] != 0xEB:
        raise ValueError(f"Expected 0xEB at gate_branch_site, got {buf[gate_off]:#x}")
    buf[gate_off] = 0x74

    elf_inv_hash = compute_ro_ptload_hash(buf, phdrs, b"METHODS-ELF-INV-V1", [(meta_va, meta_len)])
    salt = os.urandom(32)
    nonce = os.urandom(12)
    frame_entropy = derive_frame_entropy(args.oracle_dir, args.mode, args.epoch, salt)

    kdf_key = hashlib.sha256(
        b"METHODS-KDF-V1" + struct.pack("<Q", args.epoch) + salt + elf_inv_hash + frame_entropy
    ).digest()
    masked_opcode = 0xEB ^ chacha20_block(kdf_key, 1, nonce)[0]
    auth_tag = hashlib.sha256(
        b"METHODS-TAG-V1" + kdf_key + struct.pack("<Q", args.epoch) + salt + bytes([masked_opcode])
    ).digest()

    buf[meta_off : meta_off + METHODS_META_SIZE] = struct.pack(
        METHODS_META_FMT,
        METHODS_META_MAGIC,
        METHODS_META_VERSION,
        MODE_MAP[args.mode],
        args.epoch,
        salt,
        nonce,
        masked_opcode,
        0x74,
        b"\x00\x00",
        auth_tag,
    )

    final_bytes = bytes(buf)
    assert_zero_key_leak(final_bytes, [kdf_key, frame_entropy])
    args.output.write_bytes(final_bytes)
    os.chmod(args.output, 0o755)
    print(
        f"Built {args.output.name}: mode={args.mode} epoch={args.epoch} "
        f"gate={gate_va:#x} (EB->74) sha256={hashlib.sha256(final_bytes).hexdigest()[:16]}... key_in_elf=0"
    )


if __name__ == "__main__":
    main()
