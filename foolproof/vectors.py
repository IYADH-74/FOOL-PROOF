"""Raw EMBER record <-> 2,568-d vector, via thrember (single shared extractor).

FoolProof: real malware routinely ships with deliberately malformed headers, exactly
to break static-analysis parsers like this one -- that is itself an evasion trick,
not a bug in the file. thrember's own PEFeatureExtractor.raw_features() builds all 12
feature groups in one dict comprehension, protected only by a try/except around
constructing the pefile.PE object (and only for 2 exception types: PEFormatError,
AttributeError). If parsing succeeds well enough to build a `pe` object but any ONE
of the 12 groups then throws on some other malformed field (pefile is not hardened
against adversarial input), the whole extraction crashes and the file can't be
scored at all -- a free pass for anything that corrupts its own headers badly enough.

resilient_raw_features() below extracts each of the 12 groups independently, so one
broken group never loses the other 11: it falls back to the same "not a valid PE"
shape thrember already defines for `pe=None` (proven safe -- every group already
guards that case), and as a last resort to an all-zero group. It reports exactly
which groups (if any) had to degrade, so the UI can say so instead of silently
losing signal or crashing. A file that fails every group is still scored, just on
whatever byte-level signal (size, entropy, strings) survives -- which is itself
useful, since "could not be parsed at all" is suspicious in its own right.
"""

from __future__ import annotations

import functools
import hashlib

import numpy as np

MAX_BYTES = 200 * 1024 * 1024  # matches the app's uploader limit


@functools.lru_cache(maxsize=1)
def extractor():
    from thrember.features import PEFeatureExtractor
    return PEFeatureExtractor()


def vectorize(raw: dict) -> np.ndarray:
    return np.asarray(extractor().process_raw_features(raw), dtype=np.float32)


def resilient_raw_features(bytez: bytes) -> tuple[dict, list[str]]:
    """Like PEFeatureExtractor.raw_features(), but a broken feature group never
    loses the rest of the file.

    Returns (raw, warnings): warnings lists each feature group that had to fall
    back to a degraded parse, plus "pe" itself if no PE structure could be built
    at all. Empty warnings means a clean parse. Never raises for any input bytes
    short of MAX_BYTES (that limit is enforced by the caller, not here).
    """
    import pefile  # thrember's own dependency; only touched here, never executed

    ext = extractor()
    warnings: list[str] = []

    pe = None
    if len(bytez) < 64 or bytez[:2] != b"MZ":
        warnings.append("pe (no MZ header: not a Windows .exe/.dll)")
    else:
        try:
            pe = pefile.PE(data=bytez)
        except Exception as exc:  # noqa: BLE001 -- ANY malformed-header crash, not just PEFormatError
            warnings.append(f"pe ({type(exc).__name__}: {exc})")

    raw: dict = {"sha256": hashlib.sha256(bytez).hexdigest()}
    for fe in ext.features:
        try:
            raw[fe.name] = fe.raw_features(bytez, pe)
            continue
        except Exception:  # noqa: BLE001 -- this group chokes on this specific pe object
            pass
        try:  # fall back to the "not a valid PE" shape thrember already defines for every group
            raw[fe.name] = fe.raw_features(bytez, None)
        except Exception:  # noqa: BLE001 -- last resort: this group degrades to all-zero
            raw[fe.name] = fe.raw_features(b"", None)
        if fe.name not in warnings:
            warnings.append(fe.name)
    return raw, warnings


def vectorize_bytes(bytez: bytes) -> tuple[np.ndarray, dict, list[str]]:
    """Feature vector + raw record + parse warnings for PE bytes already in memory.

    Never raises on malformed/adversarial input; only on bytez over MAX_BYTES.
    """
    if len(bytez) > MAX_BYTES:
        raise ValueError(f"file is {len(bytez) / (1 << 20):.0f} MB, over the "
                          f"{MAX_BYTES / (1 << 20):.0f} MB limit")
    if not bytez:
        # A 0-byte "file" isn't malformed, it's nothing to parse: two of thrember's groups
        # mishandle it (GeneralFileInfo indexes byte 0 unconditionally -> IndexError; the
        # byte-histogram and byte-entropy-histogram both normalise by a sum that's zero ->
        # silent NaN). Neither is a case resilient_raw_features' per-group fallback can fix
        # (the fallback bytes are themselves empty), so it's handled directly, once, here.
        raw = {"sha256": hashlib.sha256(b"").hexdigest(),
               "general": {"size": 0, "entropy": 0.0, "is_pe": 0, "start_bytes": [0, 0, 0, 0]}}
        return np.zeros(extractor().dim, dtype=np.float32), raw, ["empty file (0 bytes): nothing to parse"]
    raw, warnings = resilient_raw_features(bytez)
    return vectorize(raw), raw, warnings


def vectorize_file(path) -> tuple[np.ndarray, dict, list[str]]:
    """Feature vector + raw record + parse warnings for a file on disk (read-only, never executed)."""
    with open(path, "rb") as fh:
        bytez = fh.read()
    return vectorize_bytes(bytez)
