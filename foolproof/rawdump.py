"""Dump RAW EMBER records (the thrember dicts) for the attack/defence subsets.

The attacker edits raw records and re-vectorises them, so it needs the raw
dicts, not the .npy rows. Selection is deterministic: a record is picked when
int(sha256[:8], 16) % modulus == 0, so the same files are chosen on every run.

  test_malware.jsonl   attack targets       test weeks, malicious, 1/20
  test_benign.jsonl    tamper-detector eval test weeks, benign, 1/20
  donors_benign.jsonl  benign donor pool    train FIT weeks only, benign, 1/25
  train_malware.jsonl  adv-training seeds   train FIT weeks only, malicious, 1/5
  train_benign.jsonl   benign augmentation  train FIT weeks only, benign, 1/5
  val_malware.jsonl    model selection      validation week (newest), malicious, 1/10

Heavy, label-adjacent fields (caps/ttps/mbc/behavior...) are dropped.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from foolproof import config

FEATURE_KEYS = ["general", "histogram", "byteentropy", "strings", "header", "section",
                "imports", "exports", "datadirectories", "richheader", "authenticode",
                "pefilewarnings"]
KEEP = FEATURE_KEYS + ["sha256", "label", "family", "file_type", "first_submission_date"]
RAW_DIR = config.DATA_DIR / "raw"


def _pick(sha: str, mod: int) -> bool:
    return int(sha[:8], 16) % mod == 0


def _slim(rec: dict, source: str) -> dict:
    out = {k: rec[k] for k in KEEP if k in rec}
    out["source"] = source
    return out


def dump(zip_path: Path, rules: list[tuple[str, callable]]) -> dict[str, int]:
    """rules: [(out_name, fn(member_name, record) -> bool)]"""
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    handles = {n: (RAW_DIR / n).open("w", encoding="utf-8") for n, _ in rules}
    seen = {n: set() for n, _ in rules}
    try:
        with zipfile.ZipFile(zip_path) as zf:
            for name in sorted(zf.namelist()):
                with zf.open(name) as fh:
                    for line in fh:
                        if not line.strip():
                            continue
                        rec = json.loads(line)
                        sha = str(rec.get("sha256", "")).lower()
                        for out, fn in rules:
                            if sha and sha not in seen[out] and fn(name, rec):
                                seen[out].add(sha)
                                handles[out].write(json.dumps(_slim(rec, name)) + "\n")
    finally:
        for h in handles.values():
            h.close()
    return {n: len(s) for n, s in seen.items()}


def newest_member(zip_path: Path) -> str:
    with zipfile.ZipFile(zip_path) as zf:
        return sorted(zf.namelist())[-1]


def load(name: str) -> list[dict]:
    with (RAW_DIR / name).open(encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def main() -> int:
    test_zip = config.DATA_DIR / "Win64_test_partial.zip"
    train_zip = config.DATA_DIR / "Win64_train_weeks.zip"
    val_week = newest_member(train_zip)   # train.py validates on the newest week
    print(dump(test_zip, [
        ("test_malware.jsonl", lambda m, r: r.get("label") == 1 and _pick(r["sha256"], 20)),
        ("test_benign.jsonl", lambda m, r: r.get("label") == 0 and _pick(r["sha256"], 20)),
    ]))
    print(dump(train_zip, [
        ("donors_benign.jsonl",
         lambda m, r: m != val_week and r.get("label") == 0 and _pick(r["sha256"], 25)),
        ("train_malware.jsonl",
         lambda m, r: m != val_week and r.get("label") == 1 and _pick(r["sha256"], 5)),
        ("train_benign.jsonl",
         lambda m, r: m != val_week and r.get("label") == 0 and _pick(r["sha256"], 5)),
        ("val_malware.jsonl",
         lambda m, r: m == val_week and r.get("label") == 1 and _pick(r["sha256"], 10)),
    ]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
