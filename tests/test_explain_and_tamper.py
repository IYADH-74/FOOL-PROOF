"""foolproof.explain.explain() shape, and foolproof.tamper.Tamper's score/explain."""

from __future__ import annotations

import numpy as np

from foolproof import explain
from foolproof.vectors import vectorize


def test_explain_shape_on_demo_targets(foolproof_detector, targets):
    booster = foolproof_detector.boosters()[0]
    for t in targets[:5]:
        x = vectorize(t)
        e = explain.explain(booster, x, foolproof_detector.threshold, raw=t)

        assert {"score", "verdict", "threshold", "pushes_malicious", "pushes_benign",
                "benign_evidence_attacker_controllable_share"} <= e.keys()
        assert isinstance(e["score"], float)
        assert 0.0 <= e["score"] <= 1.0
        assert isinstance(e["pushes_malicious"], list)
        assert isinstance(e["pushes_benign"], list)

        for side in ("pushes_malicious", "pushes_benign"):
            for entry in e[side]:
                assert isinstance(entry["reason"], str)
                assert isinstance(entry["log_odds"], (int, float))

        # sentence() should run on any explain() output without raising
        s = explain.sentence(e)
        assert isinstance(s, str) and s


def test_tamper_score_and_explain(tamper_model, targets):
    xs = np.stack([vectorize(t) for t in targets[:3]])

    scores = tamper_model.score(xs)
    assert isinstance(scores, np.ndarray)
    assert scores.shape[0] == xs.shape[0]

    e = tamper_model.explain(xs[0])
    assert isinstance(e["tampered"], bool)
    assert isinstance(e["tamper_score"], float)
    assert 0.0 <= e["tamper_score"] <= 1.0


def test_tamper_score_single_row(tamper_model, targets):
    x = vectorize(targets[0])
    scores = tamper_model.score(x)
    assert isinstance(scores, np.ndarray)
    assert scores.shape[0] == 1
