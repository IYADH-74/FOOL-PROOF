"""Loading helpers shared by every FoolProof script."""

from __future__ import annotations

import json

import numpy as np

from foolproof import config


def load_meta(split: str) -> list[dict]:
    with (config.VECTORS_DIR / f"meta_{split}.jsonl").open(encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def load_split(split: str, mmap: bool = True):
    X = np.load(config.VECTORS_DIR / f"X_{split}.npy", mmap_mode="r" if mmap else None)
    y = np.load(config.VECTORS_DIR / f"y_{split}.npy")
    return X, y


def holdout_shas() -> set[str]:
    return {l.strip().lower() for l in
            config.CHALLENGE_HOLDOUT.read_text(encoding="utf-8").split() if l.strip()}


def challenge_holdout():
    """-> (X, meta) for the frozen challenge holdout rows, in file order."""
    X, _ = load_split("challenge")
    meta = load_meta("challenge")
    hold = holdout_shas()
    idx = np.array([i for i, m in enumerate(meta)
                    if str(m.get("sha256", "")).lower() in hold], dtype=np.int64)
    return np.asarray(X[idx], dtype=np.float32), [meta[i] for i in idx]
