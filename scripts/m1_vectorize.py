"""M1 step 1: stream EMBER2024 zips into .npy matrices (skips splits already done).

    python scripts/m1_vectorize.py

Inputs (fetched by scripts/m1_fetch.ps1; precomputed EMBER v3 features, no binaries):
  train: all 52 official Win64 train weeks. Each weekly chunk lists every file twice,
         so records are deduplicated while streaming (--unique) and every 3rd unique
         file is kept (~173k files over the whole year; RAM-bounded for a 14 GB laptop)
  test : all 12 official Win64 test weeks, every unique file (sha256-disjoint from train)
  challenge: all 6,315 evasive files (full challenge.zip)
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from foolproof import config  # noqa: E402
from foolproof import vectorize_jsonl  # noqa: E402

JOBS = [
    # The challenge set mixes file types (Win32, Win64, .NET, PDF, ELF, APK);
    # keep file_type so results can be broken down instead of blended.
    ("challenge", "challenge.zip",
     ["--meta-fields", "family,tags,sha256,first_submission_date,file_type"]),
    ("test", "Win64_test_full.zip", ["--unique"]),
    ("train", "Win64_train_full.zip", ["--unique", "--record-stride", "3"]),
]


def main() -> int:
    out = config.VECTORS_DIR
    out.mkdir(parents=True, exist_ok=True)
    for split, zname, extra in JOBS:
        if (out / f"X_{split}.npy").exists() and (out / f"y_{split}.npy").exists():
            print(f"[=] {split}: already vectorized, skipping")
            continue
        rc = vectorize_jsonl.main(["--zip", str(config.DATA_DIR / zname),
                                   "--out", str(out), "--split", split, *extra])
        if rc:
            return rc
    return 0


if __name__ == "__main__":
    sys.exit(main())
