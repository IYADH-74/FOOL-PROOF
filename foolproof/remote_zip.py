"""Fetch selected members of a remote EMBER2024 zip with HTTP range requests.

The network at the hackathon was ~2 Mbit/s, so the full 7 GB Win64 release was
out of reach. A zip's central directory sits at the end of the file, so we can
list the weekly *.jsonl chunks and pull only the ones we want into a smaller
local zip that vectorize_jsonl.py reads exactly like the original.

    python -m foolproof.remote_zip --file Win64_test.zip --list
    python -m foolproof.remote_zip --file Win64_train.zip --members 0,26,51 \
        --out <data>/Win64_train_partial.zip
"""

from __future__ import annotations

import argparse
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

BASE = "https://huggingface.co/datasets/joyce8/EMBER2024/resolve/main/"


class HttpRangeFile(io.RawIOBase):
    """Read-only, seekable file over HTTP Range requests (small read-ahead)."""

    def __init__(self, url: str, block: int = 1 << 20, prefix: Path | None = None):
        """`prefix`: a partially downloaded copy of the same file; byte ranges
        it already holds are read from disk instead of the network."""
        self.url, self.block, self.pos = url, block, 0
        self.prefix = prefix if prefix and prefix.exists() else None
        self.prefix_len = self.prefix.stat().st_size if self.prefix else 0
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=60) as r:
            self.url = r.geturl()            # follow the CDN redirect once
            self.size = int(r.headers["Content-Length"])
        self._buf_start, self._buf = -1, b""

    def readable(self): return True
    def seekable(self): return True
    def tell(self): return self.pos

    def seek(self, off, whence=0):
        self.pos = {0: off, 1: self.pos + off, 2: self.size + off}[whence]
        return self.pos

    def _fetch(self, start: int, end: int) -> bytes:
        if end <= self.prefix_len:
            with self.prefix.open("rb") as f:
                f.seek(start)
                return f.read(end - start)
        req = urllib.request.Request(self.url, headers={"Range": f"bytes={start}-{end - 1}"})
        for attempt in range(8):
            try:
                with urllib.request.urlopen(req, timeout=120) as r:
                    return r.read()
            except Exception:  # noqa: BLE001 - flaky venue network: retry
                if attempt == 7:
                    raise

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        n = min(n, self.size - self.pos)
        if n <= 0:
            return b""
        b0 = self._buf_start
        if not (b0 <= self.pos and self.pos + n <= b0 + len(self._buf)):
            start = self.pos
            end = min(self.size, start + max(n, self.block))
            self._buf, self._buf_start = self._fetch(start, end), start
        off = self.pos - self._buf_start
        out = self._buf[off:off + n]
        self.pos += len(out)
        return out

    def readinto(self, b):
        data = self.read(len(b))
        b[:len(data)] = data
        return len(data)


def open_remote(name: str, prefix: Path | None = None) -> zipfile.ZipFile:
    return zipfile.ZipFile(io.BufferedReader(HttpRangeFile(BASE + name, prefix=prefix),
                                             1 << 20))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", required=True, help="e.g. Win64_train.zip")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--members", default="", help="comma-separated member indices")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--prefix", type=Path, default=None,
                    help="partial local download of the same zip to read from first")
    a = ap.parse_args(argv)
    zf = open_remote(a.file, a.prefix)
    members = sorted((i for i in zf.infolist() if not i.filename.endswith("/")),
                     key=lambda i: i.filename)
    if a.list:
        for k, i in enumerate(members):
            print(f"{k:3d} {i.filename:50s} @{i.header_offset:>11d} "
                  f"{i.compress_size / 2**20:8.1f} MB "
                  f"-> {i.file_size / 2**20:8.1f} MB")
        print(f"total compressed {sum(i.compress_size for i in members) / 2**20:.0f} MB")
        return 0
    idx = [int(x) for x in a.members.split(",") if x.strip()]
    a.out.parent.mkdir(parents=True, exist_ok=True)
    have = set()
    if a.out.exists():
        with zipfile.ZipFile(a.out) as z:
            have = set(z.namelist())
    with zipfile.ZipFile(a.out, "a", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=1) as dst:
        for k in idx:
            info = members[k]
            if info.filename in have:
                print(f"[=] {info.filename} already present")
                continue
            print(f"[*] fetching {info.filename} ({info.compress_size / 2**20:.0f} MB)",
                  flush=True)
            with zf.open(info) as src, dst.open(info.filename, "w") as out:
                while chunk := src.read(1 << 22):
                    out.write(chunk)
            print(f"[+] {info.filename} done", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
