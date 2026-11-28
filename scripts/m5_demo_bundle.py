"""M5: build the small, committed demo bundle so app.py runs offline from a fresh clone.

    python scripts/m5_demo_bundle.py

demo/donors.jsonl   250 benign donor records (training weeks; EMBER2024 feature records)
demo/targets.jsonl  held-out TEST malware feature records, labelled by what the live demo
                    will show (same attacker, same seeds, same donors as the app):
                      story=caught        baseline fooled, FoolProof still says malicious
                      story=still_evades  FoolProof fooled too (shown for honesty)
These are EMBER feature dictionaries, not binaries: nothing executable is shipped.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from foolproof import config, rawdump  # noqa: E402
from foolproof.attack import run  # noqa: E402
from foolproof.model import Detector, baseline  # noqa: E402
from foolproof.vectors import vectorize  # noqa: E402

DEMO = config.REPO / "demo"
N_DONORS, N_CAUGHT, N_EVADE = 250, 24, 4
ATTACK = dict(max_queries=300, max_ops=10)


def main() -> int:
    DEMO.mkdir(exist_ok=True)
    rng = np.random.default_rng(config.SEED)
    all_d = rawdump.load("donors_benign.jsonl")
    donors = [all_d[i] for i in sorted(rng.choice(len(all_d), N_DONORS, replace=False))]
    tmal = rawdump.load("test_malware.jsonl")
    b, fp = baseline(), Detector.load("foolproof")
    _, rows = run.run(b.abs_model_files(), b.threshold, tmal, donors, keep_raw=True, **ATTACK)
    caught, evade = [], []
    for i, r in enumerate(rows):
        if not (r["evaded"] and r["ops"]):
            continue
        s = float(fp.predict(vectorize(r["final_raw"]))[0])
        (caught if s >= fp.threshold else evade).append((i, s))
    picks = [(i, "caught") for i, _ in caught[:N_CAUGHT]] + [(i, "still_evades") for i, _ in evade[:N_EVADE]]
    with (DEMO / "targets.jsonl").open("w", encoding="utf-8") as fh:
        for i, story in sorted(picks):
            fh.write(json.dumps({**tmal[i], "demo_seed": config.SEED + i, "story": story}) + "\n")
    with (DEMO / "donors.jsonl").open("w", encoding="utf-8") as fh:
        for d in donors:
            fh.write(json.dumps(d) + "\n")
    print(f"targets: {len(picks)} ({len(caught)} caught / {len(evade)} still evade available), "
          f"donors: {len(donors)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
