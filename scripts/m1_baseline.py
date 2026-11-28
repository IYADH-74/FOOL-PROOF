"""M1 step 2: train the DaOrcsEDR baseline and write results/baseline_metrics.json.

    python scripts/m1_baseline.py

Same train.py logic as DaOrcsEDR (dedup, newest-weeks validation, threshold
picked on validation at FPR<=0.5%, half of the challenge set joins training).
FoolProof addition: the challenge holdout is frozen to splits/challenge_holdout.txt
on first run and read back afterwards, so it never joins any training run.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from foolproof import config  # noqa: E402
from foolproof import train  # noqa: E402


def holdout_breakdown(model_path: Path, thr: float) -> dict:
    """Catch rate on the frozen challenge holdout, split by file type.

    The challenge set is NOT Win64-only: it also holds Win32, .NET and non-PE
    files (PDF/ELF/APK) that a Win64 PE model was never meant to see. Reporting
    one blended number would hide that, so we report every slice.
    """
    import lightgbm as lgb
    import numpy as np

    from foolproof import data
    Xh, meta = data.challenge_holdout()
    p = lgb.Booster(model_file=str(model_path)).predict(Xh)
    ft = np.array([m.get("file_type", "?") for m in meta])
    slices = {"all": np.ones(len(ft), bool),
              "pe_only (Win32+Win64+Dot_Net)": np.isin(ft, ["Win32", "Win64", "Dot_Net"]),
              "non_pe (PDF+ELF+APK)": np.isin(ft, ["PDF", "ELF", "APK"])}
    for t in sorted(set(ft)):
        slices[t] = ft == t
    return {k: {"n": int(s.sum()), "caught_at_operating_threshold": float((p[s] >= thr).mean())}
            for k, s in slices.items() if s.any()}


def main() -> int:
    config.MODELS_DIR.mkdir(exist_ok=True)
    config.RESULTS_DIR.mkdir(exist_ok=True)
    full = config.MODELS_DIR / "baseline.metrics.json"
    rc = train.main([
        "--vectors", str(config.VECTORS_DIR),
        "--model", str(config.BASELINE_MODEL),
        "--metrics", str(full),
        "--challenge", str(config.VECTORS_DIR / "X_challenge.npy"),
        "--challenge-train-frac", "0.5",
        "--challenge-holdout", str(config.CHALLENGE_HOLDOUT),
        "--max-fpr", str(config.MAX_FPR),
        "--num-threads", "8",          # fixed thread count -> reproducible
        "--skew-rows", "0",            # analyzer-skew check is DaOrcsEDR-specific
    ])
    if rc:
        return rc
    m = json.loads(full.read_text(encoding="utf-8"))
    t, c, v = m["test"], m["challenge"], m["validation"]
    out = {
        "model": "baseline (DaOrcsEDR train.py logic, LightGBM)",
        "operating_threshold": m["operating_threshold"],
        "threshold_rule": f"largest-TPR threshold with validation FPR <= {config.MAX_FPR}",
        "trees": m["trees"],
        "data": m["data"],
        "validation": {"n": v["n"], "roc_auc": v["roc_auc"],
                       "tpr": v["tpr_at_max_fpr"], "fpr": v["fpr_at_max_fpr"]},
        "test": {"n": t["n"], "roc_auc": t["roc_auc"],
                 "tpr_at_operating_threshold": t["tpr_at_operating_threshold"],
                 "fpr_at_operating_threshold": t["fpr_at_operating_threshold"]},
        "challenge_holdout": {"n": c["n"],
                              "caught_at_operating_threshold": c["caught_at_operating_threshold"],
                              "caught_at_0.5": c["caught_at_0.5"],
                              "split_file": "splits/challenge_holdout.txt"},
    }
    out["challenge_holdout"]["by_file_type"] = holdout_breakdown(
        config.BASELINE_MODEL, m["operating_threshold"])
    p = config.RESULTS_DIR / "baseline_metrics.json"
    p.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
