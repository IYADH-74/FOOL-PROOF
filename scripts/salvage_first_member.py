"""One-off recovery: pull the first, complete member out of a zip whose central
directory was never written (fetcher stopped after member 0). Verifies CRC.

    python scripts/salvage_first_member.py <broken.zip> <out_dir>
"""

import struct
import sys
import zlib
from pathlib import Path

src, out = Path(sys.argv[1]), Path(sys.argv[2])
with src.open("rb") as f:
    h = f.read(30)
    sig, _ver, _flag, method, _t, _d, crc, csize, usize, n, e = struct.unpack("<IHHHHHIIIHH", h)
    assert sig == 0x04034B50, "no local header at offset 0"
    name = f.read(n).decode()
    f.read(e)
    raw = f.read(csize)
assert len(raw) == csize, f"truncated: {len(raw)} of {csize}"
data = zlib.decompress(raw, -15) if method == 8 else raw
assert len(data) == usize and zlib.crc32(data) & 0xFFFFFFFF == crc, "CRC/size mismatch"
out.mkdir(parents=True, exist_ok=True)
(out / name).write_bytes(data)
print(f"[+] salvaged {name}: {usize / 2**20:.0f} MB, CRC OK")
