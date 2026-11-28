"""Raw EMBER record <-> 2,568-d vector, via thrember (single shared extractor)."""

from __future__ import annotations

import functools

import numpy as np


@functools.lru_cache(maxsize=1)
def extractor():
    from thrember.features import PEFeatureExtractor
    return PEFeatureExtractor()


def vectorize(raw: dict) -> np.ndarray:
    return np.asarray(extractor().process_raw_features(raw), dtype=np.float32)


def vectorize_file(path) -> tuple[np.ndarray, dict]:
    """Feature vector + raw record for a PE file on disk (read-only, never executed)."""
    with open(path, "rb") as fh:
        bytez = fh.read()
    raw = extractor().raw_features(bytez)
    return vectorize(raw), raw
