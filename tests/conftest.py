"""Shared fixtures for the FoolProof test suite.

Everything here loads from the repo's own committed files (models/, demo/) --
no dependency on the external ember_data directory. Detector/baseline/Tamper
construction loads LightGBM boosters from disk, which isn't free, so these are
session-scoped and built once.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from foolproof.model import Detector, baseline  # noqa: E402
from foolproof.tamper import Tamper  # noqa: E402


def _load_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def foolproof_detector() -> Detector:
    return Detector.load("foolproof")


@pytest.fixture(scope="session")
def baseline_detector() -> Detector:
    return baseline()


@pytest.fixture(scope="session")
def tamper_model() -> Tamper:
    return Tamper()


@pytest.fixture(scope="session")
def targets() -> list[dict]:
    return _load_jsonl(REPO_ROOT / "demo" / "targets.jsonl")


@pytest.fixture(scope="session")
def donors() -> list[dict]:
    return _load_jsonl(REPO_ROOT / "demo" / "donors.jsonl")
