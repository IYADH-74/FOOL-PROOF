"""M6: fill the README's generated sections from results/*.json and git history.

    python scripts/m6_readme.py

Replaces the text between <!-- AUTO:name --> and <!-- /AUTO:name --> markers, so no
number in the README is typed by hand.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from foolproof import config  # noqa: E402

R = config.RESULTS_DIR


def pct(x: float) -> str:
    return f"{100 * x:.1f}%"


def results_md() -> str:
    c = json.loads((R / "comparison.json").read_text())
    t = json.loads((R / "tamper_metrics.json").read_text())["test"]
    sel = json.loads((R / "m3_selection.json").read_text())
    b, f = c["baseline"], c["foolproof"]
    att = b["attack"]
    rows = [
        ("Normal test malware caught (TPR)", pct(b["test"]["tpr"]), pct(f["test"]["tpr"])),
        ("Legit test files falsely flagged (FPR)", f"{100 * b['test']['fpr']:.2f}%",
         f"{100 * f['test']['fpr']:.2f}%"),
        ("Test ROC-AUC", f"{b['test']['roc_auc']:.4f}", f"{f['test']['roc_auc']:.4f}"),
        (f"**Malware caught under attack** ({att['budget']['max_queries']} queries, "
         f"{att['budget']['max_ops']} edits)", f"**{pct(b['attack']['detection_rate_under_attack'])}**",
         f"**{pct(f['attack']['detection_rate_under_attack'])}**"),
        ("Challenge holdout caught: PE files", pct(b["challenge_holdout"]["pe_only"]["caught"]),
         pct(f["challenge_holdout"]["pe_only"]["caught"])),
        ("Challenge holdout caught: Win64 only", pct(b["challenge_holdout"]["Win64"]["caught"]),
         pct(f["challenge_holdout"]["Win64"]["caught"])),
    ]
    out = ["| Unseen data | Baseline (DaOrcsEDR recipe) | FoolProof |", "|---|---|---|"]
    out += [f"| {a} | {x} | {y} |" for a, x, y in rows]
    curve = " · ".join(f"{cb['budget_queries']}q: {pct(cb['detection_rate'])} → {pct(cf['detection_rate'])}"
                       for cb, cf in zip(b["attack"]["curve"], f["attack"]["curve"]))
    out += ["", f"Detection vs attack budget (baseline → FoolProof): {curve}.", "",
            f"**Tamper alarm** (separate model, test data): flags {pct(t['flagged_attacked_malware'])} of "
            f"attacked malware and {pct(t['flagged_perturbed_benign'])} of edited goodware; false alarm on "
            f"{pct(t['false_alarm_clean_test_benign_all'])} of untouched legit files (AUC "
            f"{t['auc_clean_vs_tampered']:.3f}).", "",
            f"Thresholds were chosen on validation (FPR ≤ {config.MAX_FPR:.1%}). FoolProof = candidate "
            f"`{sel['selected']}`, picked by validation: {sel['rule']}. Test numbers were computed once "
            f"(`scripts/m3_evaluate.py`). Sizes: {b['test']['n']:,} test rows, "
            f"{att['n_targets']} attacked test malware, {b['challenge_holdout']['all']['n']:,} challenge-holdout files.",
            "", "![robustness curve](results/attack_comparison.png)"]
    return "\n".join(out)


def history_md() -> str:
    log = subprocess.run(["git", "log", "--reverse", "--format=- `%h` %s"], cwd=config.REPO,
                         capture_output=True, text=True, check=True).stdout.strip()
    return log


def main() -> int:
    readme = config.REPO / "README.md"
    text = readme.read_text(encoding="utf-8")
    for name, fn in [("RESULTS", results_md), ("HISTORY", history_md)]:
        pat = re.compile(rf"(<!-- AUTO:{name} -->)(.*?)(<!-- /AUTO:{name} -->)", re.S)
        if not pat.search(text):
            print(f"[!] marker AUTO:{name} missing")
            return 1
        text = pat.sub(lambda m: f"{m.group(1)}\n{fn()}\n{m.group(3)}", text)
    readme.write_text(text, encoding="utf-8")
    print("[+] README.md updated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
