"""Tamper signal: "this file looks edited to evade detection".

A separate LightGBM model learns the fingerprints our evasion operators leave
(docs/threat_model.md). It is trained on MATCHED PAIRS from the training split:
the same file clean (label 0) and after edits (label 1), for malware (attacked)
and goodware (randomly perturbed). Because every file appears on both sides, it
cannot learn "malware vs goodware", only "edited vs not edited". Pairs whose
edit changed nothing are dropped. Split by file for early stopping and threshold
(<= 1% false alarms on clean held-out files).
"""

from __future__ import annotations

import json

import numpy as np

from foolproof import config, explain, rawdump
from foolproof.vectors import vectorize

AUG = config.VECTORS_DIR / "aug"
MODEL = config.MODELS_DIR / "tamper.txt"
SPEC = config.MODELS_DIR / "tamper.json"
MAX_FALSE_ALARM = 0.01

# reason key -> how the matching evasion trick reads in plain words
TRICK = {
    "signature": "a certificate table that doesn't fit the file (possible copied signature)",
    "overlay": "data appended after the end of the program",
    "import_funcs": "a padded import table (APIs imported but plausibly never used)",
    "import_libs": "extra DLLs in the import table",
    "strings_amount": "injected blocks of readable text",
    "strings_charset": "injected blocks of readable text",
    "strings_ioc": "injected strings",
    "sections": "an extra section that looks unused",
    "header": "header metadata copied from another program",
    "rich": "a build fingerprint (Rich header) copied from another program",
    "size": "file padded with extra bytes",
    "bytes": "byte statistics diluted by appended content",
    "entropy_profile": "entropy profile diluted by appended content",
    "datadirs": "data-directory entries inconsistent with the rest of the file",
}


def _pairs():
    tm = rawdump.load("train_malware.jsonl")
    tb = rawdump.load("train_benign.jsonl")
    clean = np.stack([vectorize(r) for r in tm + tb])
    groups = list(range(len(tm))) + list(range(len(tm), len(tm) + len(tb)))
    Xs, gs = [clean], [np.array(groups)]
    ys = [np.zeros(len(clean), np.int8)]
    for name, base in [("X_adv_r1_vs_baseline.npy", 0), ("X_adv_r2_vs_adv1.npy", 0),
                       ("X_benign_perturbed.npy", len(tm))]:
        X = np.load(AUG / name)
        ref = clean[base:base + len(X)]
        changed = np.abs(X - ref).max(axis=1) > 1e-6
        Xs.append(X[changed])
        ys.append(np.ones(int(changed.sum()), np.int8))
        gs.append(np.arange(base, base + len(X))[changed])
    return np.vstack(Xs), np.concatenate(ys), np.concatenate(gs)


def train_model() -> dict:
    import lightgbm as lgb
    X, y, g = _pairs()
    rng = np.random.default_rng(config.SEED)
    files = np.unique(g)
    held = set(rng.choice(files, size=len(files) // 7, replace=False).tolist())
    hv = np.fromiter((gi in held for gi in g), bool, len(g))
    params = {"objective": "binary", "learning_rate": 0.05, "num_leaves": 63,
              "min_data_in_leaf": 50, "feature_fraction": 0.5, "bagging_fraction": 0.8,
              "bagging_freq": 1, "lambda_l2": 10.0, "seed": config.SEED, "verbose": -1,
              "num_threads": 8, "deterministic": True, "force_row_wise": True}
    b = lgb.train(params, lgb.Dataset(X[~hv], y[~hv]), 1000,
                  valid_sets=[lgb.Dataset(X[hv], y[hv])],
                  callbacks=[lgb.early_stopping(50, verbose=False)])
    b.save_model(str(MODEL), num_iteration=b.best_iteration)
    s = b.predict(X[hv], num_iteration=b.best_iteration)
    neg = np.sort(s[y[hv] == 0])
    thr = float(neg[int(np.ceil((1 - MAX_FALSE_ALARM) * len(neg))) - 1]) + 1e-9
    spec = {"threshold": thr, "rule": f"<= {MAX_FALSE_ALARM:.0%} false alarms on held-out clean training files",
            "train_rows": int((~hv).sum()), "heldout_rows": int(hv.sum()),
            "heldout_tpr": float((s[y[hv] == 1] >= thr).mean()),
            "heldout_false_alarm": float((s[y[hv] == 0] >= thr).mean()),
            "trees": int(b.best_iteration)}
    SPEC.write_text(json.dumps(spec, indent=2), encoding="utf-8")
    return spec


class Tamper:
    def __init__(self):
        import lightgbm as lgb
        self.b = lgb.Booster(model_file=str(MODEL))
        self.threshold = json.loads(SPEC.read_text())["threshold"]

    def score(self, X) -> np.ndarray:
        X = np.asarray(X, dtype=np.float32)
        return self.b.predict(X[None] if X.ndim == 1 else X)

    def explain(self, x) -> dict:
        c = explain.contributions(self.b, x)[0]
        p = float(1 / (1 + np.exp(-c.sum())))
        gr = explain.group(c)
        tricks = [TRICK.get(k, explain.REASONS[k][0].lower())
                  for k, v in sorted(gr.items(), key=lambda kv: -kv[1]) if v > 0.25][:3]
        tricks = list(dict.fromkeys(tricks))
        return {"tamper_score": p, "tampered": p >= self.threshold,
                "threshold": self.threshold, "looks_like": tricks if p >= self.threshold else []}
