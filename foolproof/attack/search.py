"""Black-box, score-only, budgeted evasion attacker (seeded, reproducible).

The attacker only sees P(malicious) for a candidate (score oracle). Each round it
proposes `beam` random operator applications on the current best variant,
queries them all, and keeps the lowest-scoring one if it improves. It stops when
the score drops below the detector's operating threshold (evaded), the query
budget N is spent, or K operations have been applied.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from foolproof.attack.operators import Op, apply_op, sample_op
from foolproof.vectors import vectorize


@dataclass
class AttackResult:
    start_score: float
    final_score: float
    evaded: bool
    queries: int
    ops: list[Op] = field(default_factory=list)
    score_trace: list[tuple[int, float]] = field(default_factory=list)  # (queries, best)
    final_raw: dict | None = None


class Oracle:
    """Counts queries. `predict` takes an (n, 2568) float32 matrix."""

    def __init__(self, predict):
        self.predict = predict
        self.queries = 0

    def __call__(self, X: np.ndarray) -> np.ndarray:
        self.queries += len(X)
        return np.asarray(self.predict(X), dtype=np.float64)


def attack(raw: dict, oracle: Oracle, threshold: float, donors: list[dict], *,
           max_queries: int = 200, max_ops: int = 10, beam: int = 8,
           seed: int = 0) -> AttackResult:
    rng = np.random.default_rng(seed)
    q0 = oracle.queries
    cur = raw
    cur_s = float(oracle(vectorize(raw)[None])[0])
    res = AttackResult(cur_s, cur_s, cur_s < threshold, 1, [], [(1, cur_s)], raw)
    while not res.evaded and len(res.ops) < max_ops:
        left = max_queries - (oracle.queries - q0)
        if left <= 0:
            break
        ops = [sample_op(rng, donors) for _ in range(min(beam, left))]
        cands = [apply_op(cur, op, donors) for op in ops]
        s = oracle(np.stack([vectorize(c) for c in cands]))
        j = int(np.argmin(s))
        used = oracle.queries - q0
        if s[j] < cur_s:
            cur, cur_s = cands[j], float(s[j])
            res.ops.append(ops[j])
        res.score_trace.append((used, cur_s))
        res.evaded = cur_s < threshold
    res.final_score, res.final_raw = cur_s, cur
    res.queries = oracle.queries - q0
    return res


def evaded_within(res: AttackResult, threshold: float, budget: int) -> bool:
    """Would the attack have evaded if it had stopped after `budget` queries?"""
    best = res.start_score
    for q, s in res.score_trace:
        if q <= budget:
            best = s
    return best < threshold
