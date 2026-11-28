"""Functionality-preserving perturbation operators on RAW EMBER v3 records.

Every operator takes a raw thrember record (the dict EMBER2024 ships per file)
and returns a modified COPY that models what a real attacker can do to the
binary WITHOUT breaking it. Operators edit the raw (un-normalised) groups and
the vector is recomputed by thrember's own process_raw_features, so hashed
buckets, normalised histograms and size ratios stay mutually consistent.

All operators are ADDITIVE or edit metadata the Windows loader ignores:
  overlay_append     append bytes after the last section (loader never maps them)
  add_section        add a new, never-executed data section
  add_imports        add IAT entries (functions are imported, never called)
  inject_strings     add a block of benign text (resource / overlay)
  edit_header        timestamp / checksum / linker+image versions (informational)
  swap_richheader    replace the undocumented Rich header (not used by the loader)
  forge_signature    attach a certificate table copied from a benign file
                     (does NOT verify; EMBER features never check validity)
Not modelled (would change behaviour or need a real binary rewriter): removing
imports, editing code, changing the entry point, packing/unpacking.
This is a feature-space APPROXIMATION of a binary attacker; see docs/threat_model.md.

Content that is "added" is always borrowed from a benign DONOR record, so the
attacker makes the file look more like goodware, the strongest realistic
strategy for an additive attacker.
"""

from __future__ import annotations

import copy
import math
from dataclasses import dataclass

import numpy as np

BENIGN_SECTION_NAMES = [".rsrc", ".data", ".rdata", ".reloc", ".pdata", ".idata",
                        ".tls", ".CRT", ".didat", ".gfids", ".00cfg", ".rsrc1"]


# --------------------------------------------------------------------------- #
# helpers: add a block of content with a donor-like byte/string distribution
# --------------------------------------------------------------------------- #

def _entropy_from_hist(h: np.ndarray) -> float:
    s = h.sum()
    if s <= 0:
        return 0.0
    p = h[h > 0] / s
    return float(-(p * np.log2(p)).sum())


def _scaled(counts, total: float) -> np.ndarray:
    c = np.asarray(counts, dtype=np.float64)
    s = c.sum()
    return np.zeros_like(c) if s <= 0 else c * (total / s)


def _add_content(r: dict, donor: dict, nbytes: int, *, text_only: bool = False,
                 random_bytes: bool = False) -> float:
    """Account for `nbytes` of new file content shaped like `donor`.

    Updates general.size/entropy, histogram, byteentropy and strings. Returns
    the entropy of the added block (used for overlay/section entropy).
    """
    nbytes = int(max(1, nbytes))
    hist = np.asarray(r["histogram"], dtype=np.float64)
    if random_bytes:
        add_h = np.full(256, nbytes / 256.0)
        add_be = np.zeros(256)
        add_be[15 * 16:] = 2048.0 * (nbytes / 1024.0) / 16.0      # top entropy bin
    else:
        if text_only:
            # printable text: donor's printable-char distribution on 0x20..0x7f
            add_h = np.zeros(256)
            add_h[0x20:0x80] = _scaled(donor["strings"]["printabledist"], nbytes)
        else:
            add_h = _scaled(donor["histogram"], nbytes)
        add_be = _scaled(donor["byteentropy"], 2048.0 * nbytes / 1024.0)
    block_entropy = _entropy_from_hist(add_h)
    hist = hist + add_h
    r["histogram"] = np.rint(hist).astype(np.int64).tolist()
    be = np.asarray(r["byteentropy"], dtype=np.float64) + add_be
    r["byteentropy"] = np.rint(be).astype(np.int64).tolist()
    r["general"]["size"] = int(r["general"]["size"] + nbytes)
    r["general"]["entropy"] = _entropy_from_hist(np.asarray(r["histogram"], float))

    # strings carried by the block, scaled by donor strings-per-byte
    if not random_bytes:
        ds, s = donor["strings"], r["strings"]
        dsize = max(1, donor["general"]["size"])
        frac = nbytes / dsize
        if text_only:  # a text block is (almost) all printable strings
            frac = nbytes / max(1, ds["printables"])
        add_n = ds["numstrings"] * frac
        add_p = ds["printables"] * frac
        tot_n = s["numstrings"] + add_n
        if tot_n > 0:
            s["avlength"] = float((s["avlength"] * s["numstrings"] + ds["avlength"] * add_n) / tot_n)
        s["numstrings"] = int(round(tot_n))
        pd = np.asarray(s["printabledist"], float) + _scaled(ds["printabledist"], add_p)
        s["printabledist"] = np.rint(pd).astype(np.int64).tolist()
        s["printables"] = int(sum(s["printabledist"]))
        s["entropy"] = _entropy_from_hist(np.asarray(s["printabledist"], float))
        sc = dict(s.get("string_counts", {}))
        for k, v in ds.get("string_counts", {}).items():
            sc[k] = int(round(sc.get(k, 0) + v * frac))
        s["string_counts"] = {k: v for k, v in sorted(sc.items()) if v > 0}
    return block_entropy


def _refresh_ratios(r: dict) -> None:
    sec = r.get("section") or {}
    size = max(1, r["general"]["size"])
    for s in sec.get("sections", []):
        s["size_ratio"] = s["size"] / size
    if "overlay" in sec:
        sec["overlay"]["size_ratio"] = sec["overlay"]["size"] / size


# --------------------------------------------------------------------------- #
# operators
# --------------------------------------------------------------------------- #

@dataclass
class Op:
    name: str
    params: dict

    def __str__(self):
        p = ", ".join(f"{k}={v}" for k, v in self.params.items() if k != "donor")
        return f"{self.name}({p})"


def overlay_append(r: dict, donor: dict, nbytes: int, random_bytes: bool = False) -> dict:
    r = copy.deepcopy(r)
    ent = _add_content(r, donor, nbytes, random_bytes=random_bytes)
    sec = r.get("section")
    if sec:
        ov = sec.setdefault("overlay", {"size": 0, "size_ratio": 0.0, "entropy": 0.0})
        old = ov["size"]
        ov["entropy"] = float((ov["entropy"] * old + ent * nbytes) / (old + nbytes))
        ov["size"] = int(old + nbytes)
        _refresh_ratios(r)
    return r


def add_section(r: dict, donor: dict, nbytes: int, name: str) -> dict:
    r = copy.deepcopy(r)
    sec = r.get("section")
    if not sec or not r.get("header"):
        return r
    ent = _add_content(r, donor, nbytes)
    vsize = int(nbytes)
    vsize_ratio = 1.0
    sec["sections"].append({"name": name, "size": int(nbytes), "entropy": float(ent),
                            "vsize": vsize, "size_ratio": 0.0, "vsize_ratio": vsize_ratio,
                            "props": ["CNT_INITIALIZED_DATA", "MEM_READ"]})
    h = r["header"]
    h["coff"]["number_of_sections"] = int(h["coff"]["number_of_sections"] + 1)
    opt = h["optional"]
    align = max(1, int(opt.get("section_alignment") or 4096))
    opt["sizeof_image"] = int(opt["sizeof_image"] + math.ceil(vsize / align) * align)
    opt["sizeof_initialized_data"] = int(opt["sizeof_initialized_data"] + nbytes)
    _refresh_ratios(r)
    return r


def add_imports(r: dict, donor: dict, n_funcs: int, rng: np.random.Generator) -> dict:
    """Union in up to n_funcs (library, function) pairs from a benign donor."""
    r = copy.deepcopy(r)
    pairs = [(lib, f) for lib, fl in (donor.get("imports") or {}).items() for f in fl]
    if not pairs:
        return r
    pick = rng.choice(len(pairs), size=min(n_funcs, len(pairs)), replace=False)
    imps = r.setdefault("imports", {})
    lower = {k.lower(): k for k in imps}
    added = 0
    for i in pick:
        lib, f = pairs[int(i)]
        key = lower.get(lib.lower(), lib)
        lower.setdefault(lib.lower(), key)
        lst = imps.setdefault(key, [])
        if f not in lst:
            lst.append(f)
            added += 1
    # new names land in the import table as strings, and grow the file a bit
    if added:
        _add_content(r, donor, 24 * added, text_only=True)
        _refresh_ratios(r)
    return r


def inject_strings(r: dict, donor: dict, nbytes: int) -> dict:
    """Benign text block (e.g. a resource / appended licence text)."""
    r = copy.deepcopy(r)
    ent = _add_content(r, donor, nbytes, text_only=True)
    sec = r.get("section")
    if sec:
        ov = sec.setdefault("overlay", {"size": 0, "size_ratio": 0.0, "entropy": 0.0})
        old = ov["size"]
        ov["entropy"] = float((ov["entropy"] * old + ent * nbytes) / (old + nbytes))
        ov["size"] = int(old + nbytes)
        _refresh_ratios(r)
    return r


HEADER_FIELDS = ["major_linker_version", "minor_linker_version",
                 "major_image_version", "minor_image_version",
                 "major_operating_system_version", "minor_operating_system_version",
                 "checksum"]


def edit_header(r: dict, donor: dict) -> dict:
    """Copy informational header fields + timestamp from a benign donor."""
    r = copy.deepcopy(r)
    if not r.get("header") or not donor.get("header"):
        return r
    r["header"]["coff"]["timestamp"] = donor["header"]["coff"]["timestamp"]
    for f in HEADER_FIELDS:
        if f in donor["header"]["optional"]:
            r["header"]["optional"][f] = donor["header"]["optional"][f]
    return r


def swap_richheader(r: dict, donor: dict) -> dict:
    r = copy.deepcopy(r)
    r["richheader"] = list(donor.get("richheader") or [])
    return r


def forge_signature(r: dict, donor: dict, cert_bytes: int = 8192) -> dict:
    """Attach a benign file's certificate table. Invalid signature, but EMBER's
    authenticode features only describe the structure, never validity."""
    r = copy.deepcopy(r)
    da = donor.get("authenticode") or {}
    if not da or not da.get("num_certs"):
        return r
    if (r.get("authenticode") or {}).get("num_certs"):
        return r          # already signed: attaching a second table is not modelled
    a = dict(da)
    ts = (r.get("header") or {}).get("coff", {}).get("timestamp", 0)
    if a.get("latest_signing_time"):
        a["signing_time_diff"] = float(a["latest_signing_time"] - ts)
    r["authenticode"] = a
    # the certificate table sits at the end of the file (after sections)
    _add_content(r, donor, cert_bytes, random_bytes=True)
    for d in r.get("datadirectories") or []:
        if isinstance(d, dict) and d.get("name") == "SECURITY":
            d["size"] = int(cert_bytes)
            d["virtual_address"] = int(r["general"]["size"] - cert_bytes)
    _refresh_ratios(r)
    return r


OPERATOR_NAMES = ["overlay_append", "overlay_random", "add_section", "add_imports",
                  "inject_strings", "edit_header", "swap_richheader", "forge_signature"]


def sample_op(rng: np.random.Generator, donors: list[dict]) -> Op:
    name = OPERATOR_NAMES[int(rng.integers(len(OPERATOR_NAMES)))]
    donor_i = int(rng.integers(len(donors)))
    size = int(2 ** rng.uniform(12, 20))            # 4 KB .. 1 MB
    p: dict = {"donor": donor_i}
    if name in ("overlay_append", "overlay_random", "inject_strings", "add_section"):
        p["nbytes"] = size
    if name == "add_section":
        p["name"] = BENIGN_SECTION_NAMES[int(rng.integers(len(BENIGN_SECTION_NAMES)))]
    if name == "add_imports":
        p["n_funcs"] = int(rng.integers(5, 60))
        p["seed"] = int(rng.integers(1 << 31))
    return Op(name, p)


def apply_op(r: dict, op: Op, donors: list[dict]) -> dict:
    d = donors[op.params["donor"]]
    n = op.name
    if n == "overlay_append":
        return overlay_append(r, d, op.params["nbytes"])
    if n == "overlay_random":
        return overlay_append(r, d, op.params["nbytes"], random_bytes=True)
    if n == "add_section":
        return add_section(r, d, op.params["nbytes"], op.params["name"])
    if n == "add_imports":
        return add_imports(r, d, op.params["n_funcs"], np.random.default_rng(op.params["seed"]))
    if n == "inject_strings":
        return inject_strings(r, d, op.params["nbytes"])
    if n == "edit_header":
        return edit_header(r, d)
    if n == "swap_richheader":
        return swap_richheader(r, d)
    if n == "forge_signature":
        return forge_signature(r, d)
    raise ValueError(n)
