"""Dump RAW EMBER records (the thrember dicts) for the attack/defence subsets.

The attacker edits raw records and re-vectorises them, so it needs the raw
dicts, not the .npy rows. Selection is deterministic: a record is picked when
int(sha256[:8], 16) % modulus == 0, so the same files are chosen on every run.

  test_malware.jsonl   attack targets       test weeks, malicious, 1/40
  test_benign.jsonl    tamper-detector eval test weeks, benign, 1/40
  donors_benign.jsonl  benign donor pool    train FIT weeks only, benign, 1/180
  train_malware.jsonl  adv-training seeds   train FIT weeks only, malicious, 1/37
  train_benign.jsonl   benign augmentation  train FIT weeks only, benign, 1/37
  val_malware.jsonl    model selection      validation weeks, malicious, 1/80

FIT / validation weeks are read from the vectorised training split with train.py's own
split logic (train.prepare), so the attack/defence subsets can never cross it.
Moduli are sized for all 52 train / 12 test weeks (~500-6,000 records per file).

Heavy, label-adjacent fields (caps/ttps/mbc/behavior...) are dropped.
"""

from __future__ import annotations

import argparse
import json
import re
import zipfile
from pathlib import Path

from foolproof import config, train

FEATURE_KEYS = ["general", "histogram", "byteentropy", "strings", "header", "section",
                "imports", "exports", "datadirectories", "richheader", "authenticode",
                "pefilewarnings"]
KEEP = FEATURE_KEYS + ["sha256", "label", "family", "file_type", "first_submission_date"]
RAW_DIR = config.DATA_DIR / "raw"
SHA_RE = re.compile(rb'"sha256":\s*"([0-9a-fA-F]{64})"')


def _pick(sha: str, mod: int) -> bool:
    return int(sha[:8], 16) % mod == 0


def _slim(rec: dict, source: str) -> dict:
    out = {k: rec[k] for k in KEEP if k in rec}
    out["source"] = source
    return out


def dump(zip_path: Path, rules: list[tuple[str, int, callable]]) -> dict[str, int]:
    """rules: [(out_name, modulus, fn(member_name, record) -> bool)]

    The sha256 is grabbed with a regex first, so only records that pass a modulus
    are json-parsed (the full release is ~30 GB of JSON)."""
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    handles = {n: (RAW_DIR / n).open("w", encoding="utf-8") for n, _, _ in rules}
    seen = {n: set() for n, _, _ in rules}
    try:
        with zipfile.ZipFile(zip_path) as zf:
            for name in sorted(zf.namelist()):
                with zf.open(name) as fh:
                    for line in fh:
                        mt = SHA_RE.search(line)
                        if not mt:
                            continue
                        sha = mt.group(1).decode().lower()
                        hit = [(o, fn) for o, mod, fn in rules
                               if _pick(sha, mod) and sha not in seen[o]]
                        if not hit:
                            continue
                        rec = json.loads(line)
                        for out, fn in hit:
                            if fn(name, rec):
                                seen[out].add(sha)
                                handles[out].write(json.dumps(_slim(rec, name)) + "\n")
    finally:
        for h in handles.values():
            h.close()
    return {n: len(s) for n, s in seen.items()}


def val_members() -> set[str]:
    """Weekly chunks train.py validates on (same dedup + newest-weeks rule)."""
    X, y = train.load_split(config.VECTORS_DIR, "train")
    meta = train.load_meta(config.VECTORS_DIR, "train", len(y))
    _, val_rows, _ = train.prepare(argparse.Namespace(no_dedup=False, val_frac=0.15), X, y, meta)
    return {meta[int(i)]["source"] for i in val_rows}


def load(name: str) -> list[dict]:
    with (RAW_DIR / name).open(encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def main() -> int:
    test_zip = config.DATA_DIR / "Win64_test_full.zip"
    train_zip = config.DATA_DIR / "Win64_train_full.zip"
    val = val_members()
    print(f"validation weeks: {sorted(val)}")
    print(dump(test_zip, [
        ("test_malware.jsonl", 40, lambda m, r: r.get("label") == 1),
        ("test_benign.jsonl", 40, lambda m, r: r.get("label") == 0),
    ]))
    print(dump(train_zip, [
        ("donors_benign.jsonl", 180, lambda m, r: m not in val and r.get("label") == 0),
        ("train_malware.jsonl", 37, lambda m, r: m not in val and r.get("label") == 1),
        ("train_benign.jsonl", 37, lambda m, r: m not in val and r.get("label") == 0),
        ("val_malware.jsonl", 80, lambda m, r: m in val and r.get("label") == 1),
    ]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
