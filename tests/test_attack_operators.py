"""Each of the 8 evasion operators (foolproof/attack/operators.py), applied to a
couple of demo targets with the committed donor pool: must re-vectorize without
raising, must actually change something (feature vector differs) for at least
one applied edit, and must never DECREASE a column harden.py marks monotone
("attacker can only increase these").

Note: operators never touch the raw record's "sha256" field (it's carried
through as the original file's identity metadata, not recomputed -- these are
feature-space edits, not real re-hashed bytes), so "changed" is checked the
same way foolproof/tamper.py's own _pairs() checks it: a feature-vector diff
above a small tolerance, not the sha256 string.

Kept deliberately small (a handful of records x all 8 operators, seeded RNG) --
this is a correctness smoke test for the attack surface, not a fuzz campaign.
"""

from __future__ import annotations

import numpy as np

from foolproof import harden
from foolproof.attack.operators import OPERATOR_NAMES, apply_op, sample_op
from foolproof.vectors import vectorize

N_RECORDS = 3


def test_each_operator_applies_and_revectorizes(targets, donors):
    rng = np.random.default_rng(0)
    sample_targets = targets[:N_RECORDS]
    changed_any = False

    for name in OPERATOR_NAMES:
        for t in sample_targets:
            # force this specific operator by sampling until it matches, bounded
            op = None
            for _ in range(200):
                candidate = sample_op(rng, donors)
                if candidate.name == name:
                    op = candidate
                    break
            assert op is not None, f"could not sample operator {name!r} within 200 draws"

            edited = apply_op(t, op, donors)
            # must re-vectorize without raising
            x0 = vectorize(t)
            x1 = vectorize(edited)
            assert x1.shape == x0.shape

            if np.abs(x1 - x0).max() > 1e-6:
                changed_any = True

    assert changed_any, "no operator changed the feature vector on any applied edit"


def test_monotone_columns_never_decrease(targets, donors):
    rng = np.random.default_rng(0)
    monotone_idx = [i for i, v in enumerate(harden.monotone_vector()) if v == 1]
    assert monotone_idx, "additive_columns() should mark at least one column monotone"

    violations = []
    for t in targets[:N_RECORDS]:
        x0 = vectorize(t)
        for name in OPERATOR_NAMES:
            op = None
            for _ in range(200):
                candidate = sample_op(rng, donors)
                if candidate.name == name:
                    op = candidate
                    break
            assert op is not None
            edited = apply_op(t, op, donors)
            x1 = vectorize(edited)
            decreased = np.flatnonzero(x1[monotone_idx] < x0[monotone_idx] - 1e-6)
            if decreased.size:
                violations.append((t["sha256"][:12], name,
                                   [monotone_idx[i] for i in decreased]))

    assert not violations, (
        "monotone ('attacker can only increase these') columns decreased after an "
        f"operator was applied -- violates harden.additive_columns()' own claim: {violations}")
