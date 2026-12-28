#!/usr/bin/env python3
"""
Encrypts lava_exec_puts (.lava_page) and the puts() message payload using dynamic LavaRand epoch entropy.
"""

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
    chacha20_xor,
    parse_elf64,
    vaddr_to_offset,
    verify_hardening,
)

LAVA_META_MAGIC = 0x4C415641454C4631
LAVA_META_VERSION = 1
LAVA_META_FMT = "<QIIQII32s12s32s"
LAVA_META_SIZE = struct.calcsize(LAVA_META_FMT)
LAVA_FRAME_SIZE = 8 * 1024 * 1024
LAVA_CHUNK_SIZE = 64
LAVA_SPARSE_CHUNKS = 64
DIGEST_MAGIC = b"LAVACCH1"

MODE_MAP = {"naive": 1, "sparse64": 2, "epoch_cache": 3}


def derive_frame_entropy(oracle_dir: Path, mode: str, epoch_id: int, salt: bytes) -> bytes:
    if mode == "naive":
        raw = (oracle_dir / f"epoch_{epoch_id}.frame").read_bytes()
        if len(raw) != LAVA_FRAME_SIZE:
            raise ValueError(f"Expected {LAVA_FRAME_SIZE} B frame")
        return hashlib.sha256(raw).digest()

    if mode == "sparse64":
        frame_path = oracle_dir / f"epoch_{epoch_id}.frame"
        if frame_path.stat().st_size != LAVA_FRAME_SIZE:
            raise ValueError(f"Expected {LAVA_FRAME_SIZE} B frame")
        mask = (LAVA_FRAME_SIZE // LAVA_CHUNK_SIZE) - 1
        idx_nonce = struct.pack("<Q4s", epoch_id, b"LV64")
        idx_bytes = b"".join(chacha20_block(salt, blk, idx_nonce) for blk in range(4))
        h = hashlib.sha256(b"LAVA-SPARSE-V1" + struct.pack("<Q", epoch_id) + salt)
        with open(frame_path, "rb") as f:
            for i in range(LAVA_SPARSE_CHUNKS):
                idx = struct.unpack_from("<I", idx_bytes, i * 4)[0] & mask
                f.seek(idx * LAVA_CHUNK_SIZE)
                chunk = f.read(LAVA_CHUNK_SIZE)
                if len(chunk) != LAVA_CHUNK_SIZE:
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
    parser = argparse.ArgumentParser(description="LavaRand ELF code+message encryptor")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mode", choices=list(MODE_MAP.keys()), default="sparse64")
    parser.add_argument("--epoch", type=int, default=1)
    parser.add_argument("--oracle-dir", type=Path, default=Path("frames"))
    parser.add_argument("--message", default="Hello, world!")
    args = parser.parse_args()

    raw = args.input.read_bytes()
    phdrs, _shdrs, symbols = parse_elf64(raw)
    verify_hardening(raw, phdrs)

    code_va, code_len = symbols["lava_exec_puts"]
    meta_va, meta_len = symbols["g_lava_meta"]
    msg_va, msg_cap = symbols["g_lava_msg_ct"]
    if meta_len != LAVA_META_SIZE:
        raise ValueError(f"g_lava_meta size mismatch: {meta_len} vs {LAVA_META_SIZE}")
    msg_bytes = args.message.encode("utf-8")
    if len(msg_bytes) >= msg_cap:
        raise ValueError("Message exceeds g_lava_msg_ct capacity")

    code_off = vaddr_to_offset(phdrs, code_va, code_len)
    meta_off = vaddr_to_offset(phdrs, meta_va, meta_len)
    msg_off = vaddr_to_offset(phdrs, msg_va, msg_cap)

    buf = bytearray(raw)
    salt = os.urandom(32)
    nonce = os.urandom(12)
    frame_entropy = derive_frame_entropy(args.oracle_dir, args.mode, args.epoch, salt)

    kdf_key = hashlib.sha256(
        b"LAVA-KDF-V1" + struct.pack("<Q", args.epoch) + salt + frame_entropy
    ).digest()

    code_plain = bytes(buf[code_off : code_off + code_len])
    code_ct = chacha20_xor(kdf_key, 1, nonce, code_plain)
    msg_ct = chacha20_xor(kdf_key, 100, nonce, msg_bytes)

    auth_tag = hashlib.sha256(
        b"LAVA-TAG-V1" + kdf_key + struct.pack("<Q", args.epoch) + salt + code_ct + msg_ct
    ).digest()

    buf[code_off : code_off + code_len] = code_ct
    buf[msg_off : msg_off + msg_cap] = msg_ct + b"\x00" * (msg_cap - len(msg_ct))
    buf[meta_off : meta_off + LAVA_META_SIZE] = struct.pack(
        LAVA_META_FMT,
        LAVA_META_MAGIC,
        LAVA_META_VERSION,
        MODE_MAP[args.mode],
        args.epoch,
        code_len,
        len(msg_bytes),
        salt,
        nonce,
        auth_tag,
    )

    final_bytes = bytes(buf)
    assert_zero_key_leak(final_bytes, [kdf_key, frame_entropy])
    if msg_bytes in final_bytes:
        raise AssertionError("Plaintext message still present in output ELF")

    args.output.write_bytes(final_bytes)
    os.chmod(args.output, 0o755)
    print(
        f"Built {args.output.name}: mode={args.mode} epoch={args.epoch} "
        f"code_enc={code_len}B msg_enc={len(msg_bytes)}B "
        f"sha256={hashlib.sha256(final_bytes).hexdigest()[:16]}... key_in_elf=0"
    )


if __name__ == "__main__":
    main()
