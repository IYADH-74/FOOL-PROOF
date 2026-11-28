"""Parallel, resumable download of selected members of a remote EMBER2024 zip.

Why: the venue link was ~2 Mbit/s with high latency; one TCP flow got ~190 KB/s
but 8 parallel range requests got ~320 KB/s. Each member's compressed bytes are
fetched in 4 MB chunks (each chunk file is atomic, so a killed run resumes),
then inflated and written into a plain local zip that vectorize_jsonl.py reads.

    python -m foolproof.fetch_members --file Win64_train.zip --members 0,17,34,51 \
        --out <data>/Win64_train_partial.zip
"""

from __future__ import annotations

import argparse
import struct
import sys
import time
import urllib.request
import zlib
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from foolproof.remote_zip import BASE, open_remote

CHUNK = 4 << 20


def _get(url: str, start: int, end: int) -> bytes:
    """Fetch one range; rides out network drops (DNS failures, resets) with
    exponential backoff capped at 60 s, for up to ~30 minutes."""
    req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end - 1}"})
    for attempt in range(40):
        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                data = r.read()
            if len(data) == end - start:
                return data
        except Exception as exc:  # noqa: BLE001 - flaky venue network: retry
            if attempt == 39:
                raise
            if attempt % 5 == 0:
                print(f"    [retry] {type(exc).__name__}: {exc}", flush=True)
        time.sleep(min(60, 2 ** min(attempt, 6)))
    raise IOError(f"short read {start}-{end}")


def fetch_member(url: str, info: zipfile.ZipInfo, parts: Path, flows: int) -> bytes:
    """-> the member's raw (still deflated) data, downloaded in parallel chunks."""
    hdr = _get(url, info.header_offset, info.header_offset + 30)
    n, e = struct.unpack("<HH", hdr[26:30])
    start = info.header_offset + 30 + n + e
    end = start + info.compress_size
    parts.mkdir(parents=True, exist_ok=True)
    ranges = [(s, min(s + CHUNK, end)) for s in range(start, end, CHUNK)]

    def one(rg):
        p = parts / f"{rg[0]}.part"
        if p.exists() and p.stat().st_size == rg[1] - rg[0]:
            return
        tmp = p.with_suffix(".tmp")
        tmp.write_bytes(_get(url, *rg))
        tmp.replace(p)                       # atomic: a chunk is all or nothing

    done = 0
    with ThreadPoolExecutor(flows) as ex:
        for _ in ex.map(one, ranges):
            done += 1
            if done % 5 == 0 or done == len(ranges):
                print(f"    {info.filename}: {done}/{len(ranges)} chunks", flush=True)
    return b"".join((parts / f"{s}.part").read_bytes() for s, _ in ranges)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", required=True)
    ap.add_argument("--members", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--flows", type=int, default=8)
    a = ap.parse_args(argv)

    zf = open_remote(a.file)
    url = zf.fp.raw.url if hasattr(zf.fp, "raw") else BASE + a.file
    members = sorted((i for i in zf.infolist() if not i.filename.endswith("/")),
                     key=lambda i: i.filename)
    cache = a.out.with_suffix(".members")
    cache.mkdir(parents=True, exist_ok=True)
    wanted = (range(len(members)) if a.members == "all"
              else [int(x) for x in a.members.split(",")])
    for k in wanted:
        info = members[k]
        dst = cache / info.filename
        if dst.exists():
            print(f"[=] {info.filename} cached")
            continue
        print(f"[*] {info.filename} ({info.compress_size / 2**20:.0f} MB, {a.flows} flows)",
              flush=True)
        raw = fetch_member(url, info, cache / f"{k}.parts", a.flows)
        data = zlib.decompress(raw, -15) if info.compress_type == zipfile.ZIP_DEFLATED else raw
        if zlib.crc32(data) & 0xFFFFFFFF != info.CRC:
            print(f"[!] CRC mismatch for {info.filename}; delete {cache / f'{k}.parts'}")
            return 1
        tmp = dst.with_suffix(".tmp")
        tmp.write_bytes(data)
        tmp.replace(dst)
        for p in (cache / f"{k}.parts").glob("*"):
            p.unlink()
        print(f"[+] {info.filename} OK (CRC verified)", flush=True)
    assemble(cache, a.out)
    return 0


def assemble(cache: Path, out: Path) -> None:
    """Pack every cached .jsonl member into `out` (stored, no recompression)."""
    tmp = out.with_suffix(".tmpzip")
    with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as z:
        for p in sorted(cache.glob("*.jsonl")):
            z.write(p, p.name)
    tmp.replace(out)
    print(f"[+] {out} <- {len(list(cache.glob('*.jsonl')))} member(s)")


if __name__ == "__main__":
    sys.exit(main())
