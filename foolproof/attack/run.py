"""Run the budgeted attacker against a LightGBM model over many targets, in parallel.

Used by M2 (vs baseline) and M3 (vs hardened model, SAME budget and seeds).
"""

from __future__ import annotations

import multiprocessing as mp
from collections import Counter

import numpy as np

from foolproof import config
from foolproof.attack.search import Oracle, attack, evaded_within

DEFAULT_BUDGETS = [0, 10, 25, 50, 100, 200, 300]
_W: dict = {}


def _init(model_files: list[str], weights: list[float] | None, donors: list[dict]):
    import lightgbm as lgb
    boosters = [lgb.Booster(model_file=m, params={"num_threads": 1}) for m in model_files]
    w = weights or [1.0 / len(boosters)] * len(boosters)

    def predict(X):
        return sum(wi * b.predict(X, num_threads=1) for wi, b in zip(w, boosters))

    _W.update(predict=predict, donors=donors)


def _one(job):
    i, raw, thr, max_q, max_ops, beam = job
    res = attack(raw, Oracle(_W["predict"]), thr, _W["donors"], max_queries=max_q,
                 max_ops=max_ops, beam=beam, seed=config.SEED + i)
    return {"i": i, "sha256": raw.get("sha256"), "family": raw.get("family"),
            "start_score": res.start_score, "final_score": res.final_score,
            "evaded": res.evaded, "queries": res.queries,
            "ops": [str(o) for o in res.ops], "op_names": [o.name for o in res.ops],
            "trace": res.score_trace,
            "final_raw": res.final_raw if res.evaded else None}


def run(model_files: list[str], threshold: float, targets: list[dict], donors: list[dict],
        *, weights: list[float] | None = None, max_queries: int = 300, max_ops: int = 10,
        beam: int = 8, budgets: list[int] = DEFAULT_BUDGETS, workers: int = 8,
        keep_raw: bool = False) -> tuple[dict, list[dict]]:
    jobs = [(i, r, threshold, max_queries, max_ops, beam) for i, r in enumerate(targets)]
    with mp.get_context("spawn").Pool(workers, _init, (model_files, weights, donors)) as pool:
        rows = pool.map(_one, jobs, chunksize=4)

    class _R:  # minimal view for evaded_within()
        def __init__(self, r):
            self.start_score, self.score_trace = r["start_score"], r["trace"]

    curve = []
    for b in budgets:
        if b == 0:
            det = float(np.mean([r["start_score"] >= threshold for r in rows]))
        else:
            det = float(np.mean([not evaded_within(_R(r), threshold, b) for r in rows]))
        curve.append({"budget_queries": b, "detection_rate": det})
    detected0 = [r for r in rows if r["start_score"] >= threshold]
    flipped = [r for r in detected0 if r["evaded"]]
    ops_used = Counter(n for r in flipped for n in r["op_names"])
    summary = {
        "n_targets": len(rows),
        "threshold": threshold,
        "budget": {"max_queries": max_queries, "max_ops": max_ops, "beam": beam},
        "curve": curve,
        "clean_detection_rate": curve[0]["detection_rate"],
        "detection_rate_under_attack": curve[-1]["detection_rate"],
        "initially_detected": len(detected0),
        "evaded_after_attack": len(flipped),
        "evasion_rate_of_detected": len(flipped) / max(1, len(detected0)),
        "median_queries_to_evade": float(np.median([r["queries"] for r in flipped])) if flipped else None,
        "median_ops_to_evade": float(np.median([len(r["ops"]) for r in flipped])) if flipped else None,
        "operator_use_in_successful_attacks": dict(ops_used.most_common()),
    }
    if not keep_raw:
        for r in rows:
            r.pop("final_raw", None)
    return summary, rows
