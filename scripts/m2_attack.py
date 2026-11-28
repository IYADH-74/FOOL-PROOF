"""M2: run the evasion attacker against the baseline on held-out TEST malware.

    python scripts/m2_attack.py            # all test-malware targets
    python scripts/m2_attack.py --limit 40 # smoke run

Writes results/attack_vs_baseline.json, results/attack_vs_baseline_samples.jsonl,
results/attack_vs_baseline.png. Needs `python -m foolproof.rawdump` first.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from foolproof import config, plots, rawdump  # noqa: E402
from foolproof.attack import run  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--max-queries", type=int, default=300)
    ap.add_argument("--max-ops", type=int, default=10)
    a = ap.parse_args()

    thr = json.loads((config.RESULTS_DIR / "baseline_metrics.json").read_text())["operating_threshold"]
    targets = rawdump.load("test_malware.jsonl")[: a.limit]
    donors = rawdump.load("donors_benign.jsonl")
    t0 = time.time()
    summary, rows = run.run([str(config.BASELINE_MODEL)], thr, targets, donors,
                            max_queries=a.max_queries, max_ops=a.max_ops)
    summary["model"] = "baseline"
    summary["targets"] = "held-out Win64 TEST malware (rawdump: sha256 % 40 == 0, all 12 test weeks)"
    summary["n_donors"] = len(donors)
    summary["seconds"] = round(time.time() - t0, 1)
    out = config.RESULTS_DIR
    (out / "attack_vs_baseline.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    with (out / "attack_vs_baseline_samples.jsonl").open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    xs = [c["budget_queries"] for c in summary["curve"]]
    ys = [c["detection_rate"] for c in summary["curve"]]
    plots.robustness_curve({"Baseline": (xs, ys)}, out / "attack_vs_baseline.png",
                           "Baseline detector under evasion attack",
                           f"{len(rows)} held-out test malware, black-box attacker, "
                           f"<= {a.max_ops} functionality-preserving edits, threshold {thr:.3f}")
    print(json.dumps({k: v for k, v in summary.items() if k != "curve"}, indent=2))
    for c in summary["curve"]:
        print(f"  budget {c['budget_queries']:>4}: {100 * c['detection_rate']:.1f}% detected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
