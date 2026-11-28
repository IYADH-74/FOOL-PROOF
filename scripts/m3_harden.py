"""M3 step 1: train hardened candidates and SELECT ON VALIDATION (never test).

    python scripts/m3_harden.py

Candidates
  adv1        base data + attacked train malware (vs baseline) + perturbed benign
  adv2        + a second round of attacked train malware (vs adv1)
  adv2_mono   adv2 data + monotone constraints on attacker-increasable columns
  ens         0.5 * baseline + 0.5 * adv2
Each gets its own threshold (validation FPR <= 0.5%). Then the attacker (same
budget as M2) attacks VALIDATION-week malware against each candidate.
Rule: highest robust validation detection among candidates whose clean
validation TPR is within 5 points of the baseline's.
Writes models/<name>.txt|json and results/m3_selection.json.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from foolproof import config, harden, rawdump  # noqa: E402
from foolproof.attack import run  # noqa: E402
from foolproof.model import Detector, baseline  # noqa: E402
from foolproof.vectors import vectorize  # noqa: E402

AUG = config.VECTORS_DIR / "aug"
ATTACK = dict(max_queries=300, max_ops=10)      # identical to M2
GEN_STOP = 0.5   # when GENERATING training examples, push variants well below 0.5
TPR_SLACK = 0.05


def attacked_train_malware(det: Detector, tag: str, targets, donors) -> np.ndarray:
    p = AUG / f"X_adv_{tag}.npy"
    if p.exists():
        return np.load(p)
    t = time.time()
    summ, rows = run.run(det.abs_model_files(), GEN_STOP, targets, donors,
                         weights=det.weights, keep_raw=True, **ATTACK)
    X = np.stack([vectorize(r["final_raw"]) for r in rows])
    np.save(p, X)
    print(f"[+] {tag}: {len(rows)} attacked train malware, "
          f"{summ['evaded_after_attack']} pushed below {GEN_STOP} ({time.time() - t:.0f}s)")
    return X


def main() -> int:
    AUG.mkdir(parents=True, exist_ok=True)
    Xf, yf, Xv, yv = harden.base_data()
    donors = rawdump.load("donors_benign.jsonl")
    tmal = rawdump.load("train_malware.jsonl")
    vmal = rawdump.load("val_malware.jsonl")

    pb = AUG / "X_benign_perturbed.npy"
    if not pb.exists():
        np.save(pb, harden.perturb_benign(rawdump.load("train_benign.jsonl"), donors,
                                          seed=config.SEED))
    Xb = np.load(pb)

    def fit_and_save(name, Xadd, yadd, monotone=None) -> Detector:
        X = np.vstack([Xf, *Xadd])
        y = np.concatenate([yf, *yadd]).astype(np.int8)
        t = time.time()
        b = harden.fit(X, y, Xv, yv, monotone)
        b.save_model(str(config.MODELS_DIR / f"{name}.txt"), num_iteration=b.best_iteration or None)
        thr = harden.val_threshold(b.predict(Xv, num_iteration=b.best_iteration or None), yv)
        d = Detector(name, [f"{name}.txt"], [1.0], thr,
                     {"fit_rows": int(len(y)), "fit_malicious": int(y.sum()),
                      "monotone": monotone is not None, "train_seconds": round(time.time() - t, 1),
                      "trees": int(b.best_iteration or b.num_trees())})
        d.save()
        print(f"[+] {name}: {len(y):,} rows, {d.info['trees']} trees, thr={thr:.4f}")
        return d

    base = baseline()
    ones = lambda X: np.ones(len(X), np.int8)   # noqa: E731
    zeros = lambda X: np.zeros(len(X), np.int8)  # noqa: E731

    Xa1 = attacked_train_malware(base, "r1_vs_baseline", tmal, donors)
    adv1 = fit_and_save("adv1", [Xa1, Xb], [ones(Xa1), zeros(Xb)])
    Xa2 = attacked_train_malware(adv1, "r2_vs_adv1", tmal, donors)
    adv2 = fit_and_save("adv2", [Xa1, Xa2, Xb], [ones(Xa1), ones(Xa2), zeros(Xb)])
    mono = fit_and_save("adv2_mono", [Xa1, Xa2, Xb], [ones(Xa1), ones(Xa2), zeros(Xb)],
                        monotone=harden.monotone_vector(True))
    ens = Detector("ens", [config.BASELINE_MODEL.name, "adv2.txt"], [0.5, 0.5], 0.0)
    ens.threshold = harden.val_threshold(ens.predict(Xv), yv)
    ens.save()

    rows = []
    for d in [base, adv1, adv2, mono, ens]:
        sv = d.predict(Xv)
        tpr = float((sv[yv == 1] >= d.threshold).mean())
        fpr = float((sv[yv == 0] >= d.threshold).mean())
        summ, _ = run.run(d.abs_model_files(), d.threshold, vmal, donors,
                          weights=d.weights, **ATTACK)
        rows.append({"name": d.name, "threshold": d.threshold, "val_clean_tpr": tpr,
                     "val_fpr": fpr, "val_attacked_malware_n": summ["n_targets"],
                     "val_detection_under_attack": summ["detection_rate_under_attack"],
                     "val_curve": summ["curve"], "info": d.info})
        print(f"    {d.name:10s} val TPR={tpr:.3f} FPR={fpr:.4f} "
              f"under-attack={summ['detection_rate_under_attack']:.3f}")

    floor = rows[0]["val_clean_tpr"] - TPR_SLACK
    ok = [r for r in rows[1:] if r["val_clean_tpr"] >= floor]
    best = max(ok or rows[1:], key=lambda r: (r["val_detection_under_attack"], r["val_clean_tpr"]))
    sel = Detector.load(best["name"]) if best["name"] != "ens" else ens
    sel.name = "foolproof"
    sel.info = {**sel.info, "selected_candidate": best["name"]}
    sel.save()
    out = {"rule": f"max validation detection under attack, s.t. clean val TPR >= "
                   f"baseline - {TPR_SLACK}", "attack_budget": ATTACK,
           "selected": best["name"], "candidates": rows}
    (config.RESULTS_DIR / "m3_selection.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"[+] selected: {best['name']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
