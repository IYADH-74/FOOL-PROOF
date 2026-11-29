"""Regression anchors against the committed demo bundle (demo/targets.jsonl):
real EMBER feature records with a known, human-reviewed verdict story. If a
future retrain breaks the model or threshold, the "caught" assertions here
should catch it.
"""

from __future__ import annotations

from foolproof.vectors import vectorize


def test_caught_targets_are_flagged_malicious(foolproof_detector, targets):
    caught = [t for t in targets if t["story"] == "caught"]
    assert caught, "fixture bundle should contain at least one 'caught' sample"
    for t in caught:
        x = vectorize(t)
        score = float(foolproof_detector.predict(x)[0])
        assert score >= foolproof_detector.threshold, (
            f"expected sha256={t['sha256'][:12]} (story=caught) to score >= threshold, "
            f"got {score:.4f} < {foolproof_detector.threshold:.4f}")


def test_still_evades_targets_score_without_error(foolproof_detector, targets):
    """These are a documented, disclosed limitation (demo/targets.jsonl 'story':
    'still_evades'): FoolProof's verdict on them is benign today. We do NOT assert
    they fall below threshold as a pass condition -- that would turn a known gap
    into something the suite "expects to keep failing to detect", which is the
    wrong framing, and a future retrain could legitimately change which specific
    samples still evade. We only track that scoring itself runs cleanly and
    returns a valid probability.
    """
    still_evades = [t for t in targets if t["story"] == "still_evades"]
    assert still_evades, "fixture bundle should contain at least one 'still_evades' sample"
    for t in still_evades:
        x = vectorize(t)
        score = float(foolproof_detector.predict(x)[0])
        assert 0.0 <= score <= 1.0
        # Not asserted either way: as of this bundle, these are known to evade
        # (score < threshold), which is the disclosed limitation, not a bug.


def test_baseline_predict_runs_on_targets(baseline_detector, targets):
    for t in targets[:5]:
        x = vectorize(t)
        score = float(baseline_detector.predict(x)[0])
        assert 0.0 <= score <= 1.0


def test_thresholds_are_valid_probabilities(foolproof_detector, baseline_detector):
    assert isinstance(foolproof_detector.threshold, float)
    assert isinstance(baseline_detector.threshold, float)
    assert 0.0 < foolproof_detector.threshold < 1.0
    assert 0.0 < baseline_detector.threshold < 1.0
