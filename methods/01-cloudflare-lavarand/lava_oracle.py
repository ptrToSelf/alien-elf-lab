#!/usr/bin/env python3
"""
Local offline simulator for a Cloudflare LavaRand-style optical entropy wall.

Each epoch synthesizes an 8 MiB raw RGB camera frame (power-of-two size:
131,072 x 64-byte chunks) by combining evolving thermal lava-blob fields with
simulated CMOS sensor shot noise, then atomically publishes:
  - epoch_<id>.frame  (8,388,608 bytes raw sensor frame)
  - epoch_<id>.digest (56 bytes pre-hashed epoch digest record)
"""

import argparse
import hashlib
import math
import os
import struct
import time
from pathlib import Path

FRAME_SIZE = 8 * 1024 * 1024
DIGEST_MAGIC = b"LAVACCH1"


def synthesize_lava_blobs(epoch_id: int, width: int = 256, height: int = 256) -> bytes:
    """Compute a compact drifting 2D thermal blob field tiled over the raw sensor frame."""
    t = epoch_id * 0.73
    blobs = [
        (
            0.5 + 0.35 * math.sin(t * (0.4 + 0.13 * i) + i * 1.7),
            0.5 + 0.35 * math.cos(t * (0.3 + 0.11 * i) + i * 2.3),
            0.018 + 0.006 * (i % 3),
        )
        for i in range(6)
    ]
    tile = bytearray(width * height)
    inv_w = 1.0 / width
    inv_h = 1.0 / height
    idx = 0
    for y in range(height):
        ny = y * inv_h
        for x in range(width):
            nx = x * inv_w
            field = 0.0
            for bx, by, r2 in blobs:
                dx = nx - bx
                dy = ny - by
                field += r2 / (dx * dx + dy * dy + 0.002)
            tile[idx] = min(255, int(field * 42.0))
            idx += 1
    return bytes(tile)


def atomic_write(path: Path, data: bytes) -> None:
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def generate_epoch(oracle_dir: Path, epoch_id: int) -> None:
    oracle_dir.mkdir(parents=True, exist_ok=True)
    blob_tile = synthesize_lava_blobs(epoch_id)
    sensor_noise = bytearray(os.urandom(FRAME_SIZE))

    # Mix evolving thermal blob field into the raw camera sensor noise across the 8 MiB frame.
    tile_len = len(blob_tile)
    for off in range(0, FRAME_SIZE, tile_len):
        end = min(off + tile_len, FRAME_SIZE)
        for i in range(end - off):
            sensor_noise[off + i] ^= blob_tile[i]

    raw_frame = bytes(sensor_noise)
    frame_path = oracle_dir / f"epoch_{epoch_id}.frame"
    atomic_write(frame_path, raw_frame)

    frame_sha = hashlib.sha256(raw_frame).digest()
    record = DIGEST_MAGIC + struct.pack("<QQ", epoch_id, time.time_ns()) + frame_sha
    atomic_write(oracle_dir / f"epoch_{epoch_id}.digest", record)

    print(
        f"LavaRand epoch {epoch_id}: frame={frame_path.name} ({FRAME_SIZE} B), "
        f"sha256={frame_sha.hex()[:16]}..."
    )


def evict_old_epochs(oracle_dir: Path, max_active: int) -> list[int]:
    """Zero-overwrite and unlink expired epoch frames beyond the rolling ring window."""
    if max_active <= 0:
        return []
    epochs = sorted(
        int(p.stem.split("_", 1)[1])
        for p in oracle_dir.glob("epoch_*.frame")
        if p.stem.split("_", 1)[1].isdigit()
    )
    evicted = []
    while len(epochs) > max_active:
        old_ep = epochs.pop(0)
        for suffix in (".frame", ".digest"):
            target = oracle_dir / f"epoch_{old_ep}{suffix}"
            if target.exists():
                size = target.stat().st_size
                with open(target, "r+b") as f:
                    f.seek(0)
                    f.write(b"\x00" * min(size, 65536))
                    f.flush()
                target.unlink()
        evicted.append(old_ep)
    return evicted


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline LavaRand-style frame oracle")
    parser.add_argument("--dir", type=Path, default=Path("frames"))
    parser.add_argument("--epochs", type=int, nargs="+", default=[1, 2])
    parser.add_argument(
        "--max-active",
        type=int,
        default=0,
        help="Volatile rolling ring window size (0 = keep all; >0 evicts older epochs)",
    )
    args = parser.parse_args()
    for ep in args.epochs:
        generate_epoch(args.dir, ep)
        evicted = evict_old_epochs(args.dir, args.max_active)
        if evicted:
            print(f"Volatile ring evicted expired epoch(s): {evicted}")


if __name__ == "__main__":
    main()
