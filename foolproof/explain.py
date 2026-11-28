"""Per-verdict explanations: exact TreeSHAP (LightGBM pred_contrib=True) grouped
into human-readable reasons.

Contributions are in log-odds; they sum (with the bias) to the model's raw score,
so "how much each reason pushed toward malicious / benign" is exact, not an estimate.
Each reason is tagged `attacker_controllable` when one of our evasion operators
can change it for free (see docs/threat_model.md).
"""

from __future__ import annotations

import functools

import numpy as np

from foolproof import train

# (key, human label, attacker_controllable)
REASONS = {
    "size": ("File size and overall entropy", True),
    "magic": ("File-format magic bytes", False),
    "bytes": ("Byte-value distribution", True),
    "entropy_profile": ("Entropy profile (packed / encrypted regions)", True),
    "strings_amount": ("Amount and length of readable strings", True),
    "strings_charset": ("Character mix inside strings", True),
    "strings_ioc": ("Suspicious string patterns (URLs, IPs, paths, registry...)", True),
    "header": ("PE header fields (timestamp, versions, sizes, flags)", True),
    "sections": ("Section layout (names, sizes, entropy, permissions)", True),
    "overlay": ("Data appended after the program (overlay)", True),
    "import_libs": ("Imported libraries (DLLs)", True),
    "import_funcs": ("Imported Windows API functions", True),
    "exports": ("Exported functions", False),
    "datadirs": ("Data directories (resources, relocations, TLS, certificate table)", True),
    "rich": ("Build-toolchain fingerprint (Rich header)", True),
    "signature": ("Digital signature (Authenticode)", True),
    "warnings": ("Malformed PE structure (parser warnings)", False),
}


@functools.lru_cache(maxsize=1)
def feature_table() -> tuple[list[str], np.ndarray]:
    """-> (feature_name per column, reason-key index per column)."""
    from thrember.features import HeaderFileInfo, StringExtractor
    off = {n: o for n, o, _ in train.layout()}
    names = [""] * train.FEATURE_DIM
    reason = [""] * train.FEATURE_DIM

    def put(i, n, r):
        names[i], reason[i] = n, r

    g = off["general"]
    for k, n in enumerate(["size", "entropy"]):
        put(g + k, f"general.{n}", "size")
    for k, n in enumerate(["is_pe", "start_byte0", "start_byte1", "start_byte2", "start_byte3"]):
        put(g + 2 + k, f"general.{n}", "magic")
    for k in range(256):
        put(off["histogram"] + k, f"histogram[0x{k:02x}]", "bytes")
        put(off["byteentropy"] + k, f"byteentropy[H{k // 16},b{k % 16}]", "entropy_profile")
    s = off["strings"]
    for k, n in [(0, "numstrings"), (1, "avlength"), (2, "printables"), (99, "string_entropy")]:
        put(s + k, f"strings.{n}", "strings_amount")
    for k in range(96):
        put(s + 3 + k, f"strings.char[{chr(0x20 + k)!r}]", "strings_charset")
    for rx, k in StringExtractor().regex_idxs.items():
        put(s + 100 + k, f"strings.pattern[{rx}]", "strings_ioc")
    h = off["header"]
    hdr = ["timestamp", "number_of_sections", "number_of_symbols", "sizeof_optional_header",
           "pointer_to_symbol_table", "machine", "subsystem", "major_image_version",
           "minor_image_version", "major_linker_version", "minor_linker_version",
           "major_os_version", "minor_os_version", "major_subsystem_version",
           "minor_subsystem_version", "sizeof_code", "sizeof_headers", "sizeof_image",
           "sizeof_initialized_data", "sizeof_uninitialized_data", "sizeof_stack_reserve",
           "sizeof_stack_commit", "sizeof_heap_reserve", "sizeof_heap_commit",
           "address_of_entrypoint", "base_of_code", "image_base", "section_alignment",
           "checksum", "number_of_rvas_and_sizes"]
    hf = HeaderFileInfo()
    hdr += [f"characteristic:{c}" for c in hf._image_characteristics]
    hdr += [f"dll_characteristic:{c}" for c in hf._dll_characteristics]
    hdr += [f"dos:{c}" for c in hf._dos_members]
    for k, n in enumerate(hdr):
        put(h + k, f"header.{n}", "header")
    sec = off["section"]
    for k, n in enumerate(["n_sections", "n_zero_size", "n_empty_name", "n_rx", "n_w",
                           "max_entropy", "min_entropy", "max_size_ratio", "min_size_ratio",
                           "max_vsize_ratio", "min_vsize_ratio"]):
        put(sec + k, f"section.{n}", "sections")
    for blk, n in enumerate(["size", "vsize", "entropy", "characteristics"]):
        for k in range(50):
            put(sec + 11 + blk * 50 + k, f"section.{n}_bucket[{k}]", "sections")
    for k in range(10):
        put(sec + 211 + k, f"section.entry_name_bucket[{k}]", "sections")
    for k, n in enumerate(["overlay_size", "overlay_size_ratio", "overlay_entropy"]):
        put(sec + 221 + k, f"section.{n}", "overlay")
    imp = off["imports"]
    put(imp, "imports.n_functions", "import_funcs")
    put(imp + 1, "imports.n_libraries", "import_libs")
    for k in range(256):
        put(imp + 2 + k, f"imports.library_bucket[{k}]", "import_libs")
    for k in range(1024):
        put(imp + 258 + k, f"imports.function_bucket[{k}]", "import_funcs")
    for k in range(129):
        put(off["exports"] + k, "exports.count" if k == 0 else f"exports.bucket[{k - 1}]", "exports")
    from thrember.features import DataDirectories
    for k, dn in enumerate(DataDirectories()._name_order):
        put(off["datadirectories"] + 2 * k, f"datadir.{dn}.size", "datadirs")
        put(off["datadirectories"] + 2 * k + 1, f"datadir.{dn}.virtual_address", "datadirs")
    put(off["datadirectories"] + 32, "datadir.has_relocs", "datadirs")
    put(off["datadirectories"] + 33, "datadir.has_dynamic_relocs", "datadirs")
    for k in range(33):
        put(off["richheader"] + k, "richheader.n_pairs" if k == 0 else f"richheader.bucket[{k - 1}]", "rich")
    for k, n in enumerate(["num_certs", "self_signed", "empty_program_name", "no_countersigner",
                           "parse_error", "chain_max_depth", "latest_signing_time",
                           "signing_time_diff"]):
        put(off["authenticode"] + k, f"authenticode.{n}", "signature")
    for k in range(88):
        put(off["pefilewarnings"] + k, f"pefilewarnings[{k}]", "warnings")
    assert all(names) and all(reason), "unmapped feature column"
    keys = list(REASONS)
    return names, np.array([keys.index(r) for r in reason])


def contributions(booster, X: np.ndarray) -> np.ndarray:
    """(n, 2569) exact TreeSHAP log-odds contributions; last column = bias."""
    X = np.asarray(X, dtype=np.float32)
    if X.ndim == 1:
        X = X[None]
    return booster.predict(X, pred_contrib=True)


def group(contrib_row: np.ndarray) -> dict[str, float]:
    _, ridx = feature_table()
    sums = np.bincount(ridx, weights=contrib_row[:-1], minlength=len(REASONS))
    return {k: float(v) for k, v in zip(REASONS, sums)}


def _hash_index(token: str, n: int) -> int:
    from sklearn.feature_extraction import FeatureHasher
    return int(FeatureHasher(n, input_type="string", alternate_sign=False)
               .transform([[token]]).indices[0])


def import_names_in_bucket(raw: dict, bucket: int) -> list[str]:
    out = []
    for lib, fl in (raw.get("imports") or {}).items():
        for f in fl:
            tok = lib.lower() + ":" + f
            if _hash_index(tok, 1024) == bucket:
                out.append(f"{lib}!{f}")
    return out


def explain(booster, x: np.ndarray, threshold: float, raw: dict | None = None,
            top_k: int = 4) -> dict:
    """Human-readable explanation of one verdict from a single LightGBM booster."""
    names, _ = feature_table()
    c = contributions(booster, x)[0]
    p = float(1.0 / (1.0 + np.exp(-c.sum())))
    groups = group(c)
    order = sorted(groups.items(), key=lambda kv: kv[1])
    mal = [(k, v) for k, v in reversed(order) if v > 0][:top_k]
    ben = [(k, v) for k, v in order if v < 0][:top_k]

    def reason(k, v):
        label, ctrl = REASONS[k]
        r = {"reason": label, "key": k, "log_odds": round(v, 3), "attacker_controllable": ctrl}
        ridx = feature_table()[1]
        cols = np.flatnonzero(ridx == list(REASONS).index(k))
        top = cols[np.argsort(-np.abs(c[cols]))][:3]
        r["top_features"] = [{"feature": names[i], "value": float(np.ravel(x)[i]),
                              "log_odds": round(float(c[i]), 3)} for i in top]
        if raw is not None and k == "import_funcs":
            ev = []
            for t in r["top_features"]:
                if t["feature"].startswith("imports.function_bucket["):
                    b = int(t["feature"].split("[")[1].rstrip("]"))
                    ev += import_names_in_bucket(raw, b)
            r["evidence"] = ev[:6]
        return r

    ben_mass = -sum(v for _, v in groups.items() if v < 0)
    ctrl_mass = -sum(v for k, v in groups.items() if v < 0 and REASONS[k][1])
    return {"score": p, "verdict": "malicious" if p >= threshold else "benign",
            "threshold": threshold,
            "pushes_malicious": [reason(k, v) for k, v in mal],
            "pushes_benign": [reason(k, v) for k, v in ben],
            "benign_evidence_attacker_controllable_share":
                round(ctrl_mass / ben_mass, 3) if ben_mass > 0 else 0.0}


def sentence(e: dict, n: int = 3) -> str:
    """One-paragraph plain-English summary of an explain() result."""
    v = e["verdict"].upper()
    side = e["pushes_malicious"] if e["verdict"] == "malicious" else e["pushes_benign"]
    why = "; ".join(r["reason"].lower() for r in side[:n]) or "no strong evidence"
    return f"{v} (score {e['score']:.3f}, threshold {e['threshold']:.3f}). Main reasons: {why}."
