"""Paths for FoolProof. Data lives OUTSIDE the repo; point at it with env vars.

    FOOLPROOF_DATA     directory holding the EMBER2024 zips
                       (default: <repo>/../ember_data)
    FOOLPROOF_VECTORS  directory holding X_*.npy / y_*.npy / meta_*.jsonl
                       (default: $FOOLPROOF_DATA/vectors)
"""

from __future__ import annotations

import os
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("FOOLPROOF_DATA", REPO.parent / "ember_data"))
VECTORS_DIR = Path(os.environ.get("FOOLPROOF_VECTORS", DATA_DIR / "vectors"))

MODELS_DIR = REPO / "models"
RESULTS_DIR = REPO / "results"
SPLITS_DIR = REPO / "splits"
LOG_DIR = REPO / "logs"

BASELINE_MODEL = MODELS_DIR / "baseline.txt"
CHALLENGE_HOLDOUT = SPLITS_DIR / "challenge_holdout.txt"

# Same FPR budget the DaOrcsEDR model was tuned for.
MAX_FPR = 5e-3
SEED = 0xE8B3

os.environ.setdefault("ML_LOG_DIR", str(LOG_DIR))
