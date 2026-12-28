#!/usr/bin/env python3
"""Binds the encrypted puts() payload to the SHA-256 of all PF_W==0 PT_LOAD segments."""

import argparse
import hashlib
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common"))
from elf_util import (
    assert_zero_key_leak,
    chacha20_xor,
    compute_ro_ptload_hash,
    parse_elf64,
    vaddr_to_offset,
    verify_hardening,
)

INV_META_MAGIC = 0x494E5642494E4431
INV_META_VERSION = 1
INV_META_FMT = "<QII32s12s32s"
INV_META_SIZE = struct.calcsize(INV_META_FMT)


def main() -> None:
    parser = argparse.ArgumentParser(description="Immutable PT_LOAD invariant binder")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--message", default="Hello, world!")
    args = parser.parse_args()

    raw = args.input.read_bytes()
    phdrs, _shdrs, syms = parse_elf64(raw)
    verify_hardening(raw, phdrs)

    meta_va, meta_len = syms["g_inv_meta"]
    msg_va, msg_cap = syms["g_inv_msg_ct"]
    if meta_len != INV_META_SIZE:
        raise ValueError(f"g_inv_meta size mismatch: {meta_len} vs {INV_META_SIZE}")
    msg_bytes = args.message.encode("utf-8")
    if len(msg_bytes) >= msg_cap:
        raise ValueError("Message exceeds g_inv_msg_ct capacity")

    meta_off = vaddr_to_offset(phdrs, meta_va, meta_len)
    msg_off = vaddr_to_offset(phdrs, msg_va, msg_cap)

    buf = bytearray(raw)
    elf_hash = compute_ro_ptload_hash(
        buf, phdrs, b"INV-PTLOAD-V1", [(meta_va, meta_len), (msg_va, msg_cap)]
    )

    salt = os.urandom(32)
    nonce = os.urandom(12)
    kdf_key = hashlib.sha256(b"INV-KDF-V1" + salt + elf_hash).digest()
    msg_ct = chacha20_xor(kdf_key, 1, nonce, msg_bytes)
    auth_tag = hashlib.sha256(b"INV-TAG-V1" + kdf_key + salt + msg_ct).digest()

    buf[msg_off : msg_off + msg_cap] = msg_ct + b"\x00" * (msg_cap - len(msg_ct))
    buf[meta_off : meta_off + INV_META_SIZE] = struct.pack(
        INV_META_FMT, INV_META_MAGIC, INV_META_VERSION, len(msg_bytes), salt, nonce, auth_tag
    )

    final_bytes = bytes(buf)
    assert_zero_key_leak(final_bytes, [kdf_key, elf_hash])
    if msg_bytes in final_bytes:
        raise AssertionError("Plaintext message leaked into ELF")

    args.output.write_bytes(final_bytes)
    os.chmod(args.output, 0o755)
    print(
        f"Bound {args.output.name}: ro_ptload_sha256={elf_hash.hex()[:16]}..., "
        f"elf_sha256={hashlib.sha256(final_bytes).hexdigest()[:16]}..., key_in_elf=0"
    )


if __name__ == "__main__":
    main()
