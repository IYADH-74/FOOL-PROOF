"""M3 building blocks: adversarial training, monotone constraints, ensembles.

Everything that is TRAINED on is derived from the training split's FIT weeks:
  * fit rows (deduplicated, older weeks) + the frozen challenge TRAIN half
  * attacked variants of train_malware.jsonl (fit weeks only)
  * randomly perturbed train_benign.jsonl (fit weeks only): the same operators
    applied to goodware, so the model learns the edits themselves are NOT evidence
Validation (newest week) is used for early stopping, the threshold, and model
selection. Test and the challenge holdout are never touched here.
"""

from __future__ import annotations

import argparse

import numpy as np

from foolproof import config, train
from foolproof.attack.operators import apply_op, sample_op
from foolproof.vectors import vectorize

# --------------------------------------------------------------------------- #
# Monotone constraints: columns that the additive attacker can only INCREASE.
# Constraint +1 = increasing the column may never lower P(malicious), so adding
# stuff can never make a file look more benign through these columns.
# Offsets follow the EMBER v3 layout (train.layout()).
# --------------------------------------------------------------------------- #

def _off(group: str) -> int:
    return {n: o for n, o, _ in train.layout()}[group]


def additive_columns(include_signature: bool = True) -> dict[str, list[int]]:
    s, h, sec, imp, au = (_off(g) for g in ("strings", "header", "section", "imports",
                                            "authenticode"))
    cols = {
        "general.size": [_off("general") + 0],
        "strings.numstrings/printables": [s + 0, s + 2],
        "strings.regex_counts": list(range(s + 100, s + 177)),
        "header.number_of_sections": [h + 1],
        "header.sizeof_image/initialized_data": [h + 17, h + 18],
        "section.n_sections": [sec + 0],
        "section.overlay_size": [sec + 221],
        "imports.all (counts + hashed, never negative)": list(range(imp, imp + 1282)),
    }
    if include_signature:
        cols["authenticode.num_certs/chain_depth"] = [au + 0, au + 5]
    return cols


def monotone_vector(include_signature: bool = True) -> list[int]:
    v = [0] * train.FEATURE_DIM
    for idx in additive_columns(include_signature).values():
        for i in idx:
            v[i] = 1
    return v


# --------------------------------------------------------------------------- #
# Base data
# --------------------------------------------------------------------------- #

def base_data():
    """-> Xf, yf, Xv, yv exactly as the baseline saw them (incl. frozen challenge train half)."""
    vec = config.VECTORS_DIR
    X, y = train.load_split(vec, "train")
    meta = train.load_meta(vec, "train", len(y))
    args = argparse.Namespace(no_dedup=False, val_frac=0.15)
    fit_rows, val_rows, _ = train.prepare(args, X, y, meta)
    Xf, yf = train.take(X, fit_rows), y[fit_rows].astype(np.int8)
    Xc = np.load(vec / "X_challenge.npy", mmap_mode="r")
    cmeta = train.load_meta(vec, "challenge", Xc.shape[0])
    ctrain = {l.strip().lower() for l in
              (config.SPLITS_DIR / "challenge_train.txt").read_text().split() if l.strip()}
    hold = {l.strip().lower() for l in config.CHALLENGE_HOLDOUT.read_text().split() if l.strip()}
    assert not (ctrain & hold), "challenge train/holdout overlap"
    crow = np.array([i for i, m in enumerate(cmeta) if str(m["sha256"]).lower() in ctrain])
    Xf = np.vstack([Xf, np.asarray(Xc[crow], dtype=np.float32)])
    yf = np.concatenate([yf, np.ones(len(crow), dtype=np.int8)])
    Xv, yv = train.take(X, val_rows), y[val_rows].astype(np.int8)
    return Xf, yf, Xv, yv


def perturb_benign(benign: list[dict], donors: list[dict], seed: int,
                   max_ops: int = 4) -> np.ndarray:
    """Apply 1..max_ops random operators to each benign record (label stays 0)."""
    rng = np.random.default_rng(seed)
    out = []
    for r in benign:
        cur = r
        for _ in range(int(rng.integers(1, max_ops + 1))):
            cur = apply_op(cur, sample_op(rng, donors), donors)
        out.append(vectorize(cur))
    return np.stack(out)


def fit(Xf, yf, Xv, yv, monotone: list[int] | None = None):
    params = dict(train.DEFAULT_PARAMS)
    params["num_threads"] = 8
    if monotone is not None:
        params["monotone_constraints"] = monotone
        params["monotone_constraints_method"] = "intermediate"
    return train.fit_booster(params, Xf, yf, Xv, yv, patience=100)


def val_threshold(scores_v: np.ndarray, yv: np.ndarray) -> float:
    return train.pick_threshold(yv, scores_v, config.MAX_FPR)
