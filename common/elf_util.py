#!/usr/bin/env python3
"""I love snake_case_ayayayayay"""

import hashlib
import struct
import subprocess
from pathlib import Path

PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

PF_X = 1
PF_W = 2
PF_R = 4

SHT_SYMTAB = 2
DT_TEXTREL = 22
DT_BIND_NOW = 24
DT_FLAGS = 30
DF_BIND_NOW = 0x8
DT_FLAGS_1 = 0x6FFFFFFB
DF_1_NOW = 0x1


def _rotl32(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _qr(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    const = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    k_words = list(struct.unpack("<8I", key))
    n_words = list(struct.unpack("<3I", nonce))
    state = const + k_words + [counter & 0xFFFFFFFF] + n_words
    w = list(state)
    for _ in range(10):
        _qr(w, 0, 4, 8, 12)
        _qr(w, 1, 5, 9, 13)
        _qr(w, 2, 6, 10, 14)
        _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15)
        _qr(w, 1, 6, 11, 12)
        _qr(w, 2, 7, 8, 13)
        _qr(w, 3, 4, 9, 14)
    out = [(w[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    off = 0
    blk = counter
    while off < len(data):
        ks = chacha20_block(key, blk, nonce)
        n = min(64, len(data) - off)
        for i in range(n):
            out[off + i] = data[off + i] ^ ks[i]
        off += n
        blk += 1
    return bytes(out)


def parse_elf64(data: bytes):
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("Input must be a 64-bit little-endian ELF")
    (
        e_type,
        e_machine,
        _e_ver,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    if e_type != 3 or e_machine != 62:
        raise ValueError(f"Expected x86-64 PIE (ET_DYN), got type={e_type}, machine={e_machine}")

    phdrs = []
    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
            struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize)
        )
        phdrs.append(
            {
                "p_type": p_type,
                "p_flags": p_flags,
                "p_offset": p_offset,
                "p_vaddr": p_vaddr,
                "p_filesz": p_filesz,
                "p_memsz": p_memsz,
                "p_align": p_align,
            }
        )

    shdrs = []
    for i in range(e_shnum):
        (
            _sh_name,
            sh_type,
            _sh_flags,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            _sh_info,
            _sh_align,
            sh_entsize,
        ) = struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        shdrs.append(
            {
                "sh_type": sh_type,
                "sh_addr": sh_addr,
                "sh_offset": sh_offset,
                "sh_size": sh_size,
                "sh_link": sh_link,
                "sh_entsize": sh_entsize,
            }
        )

    symbols = {}
    for sh in shdrs:
        if sh["sh_type"] == SHT_SYMTAB:
            strtab_sh = shdrs[sh["sh_link"]]
            strtab = data[strtab_sh["sh_offset"] : strtab_sh["sh_offset"] + strtab_sh["sh_size"]]
            count = sh["sh_size"] // sh["sh_entsize"]
            for i in range(count):
                st_name, _info, _other, _shndx, st_value, st_size = struct.unpack_from(
                    "<IBBHQQ", data, sh["sh_offset"] + i * sh["sh_entsize"]
                )
                end = strtab.find(b"\x00", st_name)
                name = strtab[st_name:end].decode("utf-8", errors="replace")
                if name:
                    symbols[name] = (st_value, st_size)

    return phdrs, shdrs, symbols


def vaddr_to_offset(phdrs: list[dict], vaddr: int, size: int) -> int:
    for ph in phdrs:
        if ph["p_type"] == PT_LOAD:
            start = ph["p_vaddr"]
            if vaddr >= start and vaddr + size <= start + ph["p_filesz"]:
                return ph["p_offset"] + (vaddr - start)
    raise ValueError(f"VMA {vaddr:#x} (+{size}) not mapped in any PT_LOAD file range")


def verify_hardening(data: bytes, phdrs: list[dict]) -> None:
    has_relro = False
    has_stack = False
    has_bind_now = False
    for ph in phdrs:
        if ph["p_type"] == PT_LOAD and (ph["p_flags"] & (PF_W | PF_X)) == (PF_W | PF_X):
            raise ValueError("Hardening violation: RWE PT_LOAD segment present")
        if ph["p_type"] == PT_GNU_RELRO:
            has_relro = True
        if ph["p_type"] == PT_GNU_STACK:
            has_stack = True
            if ph["p_flags"] & PF_X:
                raise ValueError("Hardening violation: executable GNU_STACK")
        if ph["p_type"] == PT_DYNAMIC:
            for pos in range(ph["p_offset"], ph["p_offset"] + ph["p_filesz"], 16):
                d_tag, d_val = struct.unpack_from("<qQ", data, pos)
                if d_tag == 0:
                    break
                if d_tag == DT_TEXTREL:
                    raise ValueError("Hardening violation: DT_TEXTREL present")
                if d_tag == DT_BIND_NOW:
                    has_bind_now = True
                if d_tag == DT_FLAGS and (d_val & DF_BIND_NOW):
                    has_bind_now = True
                if d_tag == DT_FLAGS_1 and (d_val & DF_1_NOW):
                    has_bind_now = True
    if not (has_relro and has_stack and has_bind_now):
        raise ValueError("Missing GNU_RELRO, GNU_STACK, or BIND_NOW")


def compute_ro_ptload_hash(
    buf: bytes | bytearray,
    phdrs: list[dict],
    domain: bytes,
    zero_ranges: list[tuple[int, int]],
) -> bytes:
    """Hash all PF_W==0 PT_LOAD segments (p_filesz bytes), zeroing specified VMA ranges."""
    h = hashlib.sha256()
    h.update(domain)
    for ph in phdrs:
        if ph["p_type"] != PT_LOAD or (ph["p_flags"] & PF_W) != 0:
            continue
        h.update(struct.pack("<QQ", ph["p_vaddr"], ph["p_filesz"]))
        seg_start = ph["p_vaddr"]
        seg_end = seg_start + ph["p_filesz"]
        seg = bytearray(buf[ph["p_offset"] : ph["p_offset"] + ph["p_filesz"]])
        for z_start, z_len in zero_ranges:
            z_end = z_start + z_len
            ov_start = max(seg_start, z_start)
            ov_end = min(seg_end, z_end)
            if ov_start < ov_end:
                seg[ov_start - seg_start : ov_end - seg_start] = b"\x00" * (ov_end - ov_start)
        h.update(seg)
    return h.digest()


def assert_zero_key_leak(binary_bytes: bytes, secrets: list[bytes]) -> None:
    for secret in secrets:
        if secret in binary_bytes:
            raise AssertionError("Full secret material leaked into ELF")
        for off in range(0, len(secret), 8):
            chunk = secret[off : off + 8]
            if len(chunk) == 8 and chunk in binary_bytes:
                raise AssertionError(f"8-byte secret slice leaked at offset {off}")


def check_hardening_tools(binary: Path) -> None:
    """Verify readelf -W -l, -d, and -n invariants via binutils."""
    ph = subprocess.run(["readelf", "-W", "-l", str(binary)], capture_output=True, text=True, check=True)
    for line in ph.stdout.splitlines():
        s = line.strip()
        if (s.startswith("LOAD") or s.startswith("GNU_STACK")) and "RWE" in line:
            raise AssertionError(f"RWE segment in {binary}: {line}")
    assert "GNU_RELRO" in ph.stdout and "GNU_STACK" in ph.stdout

    dyn = subprocess.run(["readelf", "-d", str(binary)], capture_output=True, text=True, check=True)
    assert "BIND_NOW" in dyn.stdout or "NOW" in dyn.stdout
    assert "TEXTREL" not in dyn.stdout

    notes = subprocess.run(["readelf", "-n", str(binary)], capture_output=True, text=True, check=True)
    assert "IBT" in notes.stdout and "SHSTK" in notes.stdout
