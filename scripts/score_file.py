"""Score real PE files on disk with baseline + FoolProof + tamper signal.

    python scripts/score_file.py C:\\Windows\\System32\\notepad.exe [more files...]
    python scripts/score_file.py --explain C:\\Windows\\System32\\notepad.exe

Files are only READ (thrember parses the bytes); nothing is executed or modified.
Use benign files only: FoolProof's demo never handles real malware binaries.

Parsing degrades gracefully instead of crashing: a malformed or adversarially
corrupted header never loses the whole file, just the feature group(s) it broke
(see foolproof/vectors.py:resilient_raw_features). The "parse" column says so.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from foolproof import explain, tamper  # noqa: E402
from foolproof.model import Detector, baseline  # noqa: E402
from foolproof.vectors import vectorize_file  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--explain", action="store_true")
    a = ap.parse_args()
    fp, b, T = Detector.load("foolproof"), baseline(), tamper.Tamper()
    print(f"{'file':28s} {'baseline':>9s} {'FoolProof':>9s} {'verdict':>10s} {'tamper':>7s} certs  parse")
    for p in a.files:
        try:
            x, raw, warnings = vectorize_file(p)
        except (OSError, ValueError) as exc:  # unreadable path, or over the size limit
            print(f"{Path(p).name:28s} could not read: {exc}")
            continue
        sf = float(fp.predict(x)[0])
        certs = (raw.get("authenticode") or {}).get("num_certs")
        parse = "clean" if not warnings else f"{len(warnings)} group(s) degraded: {', '.join(warnings)}"
        print(f"{Path(p).name:28s} {float(b.predict(x)[0]):9.3f} {sf:9.3f} "
              f"{'MALICIOUS' if sf >= fp.threshold else 'benign':>10s} "
              f"{float(T.score(x)[0]):7.2f} {certs}  {parse}")
        if a.explain:
            print("   ", explain.sentence(explain.explain(fp.boosters()[0], x, fp.threshold, raw=raw)))
    print(f"(FoolProof threshold {fp.threshold:.3f}, tamper threshold {T.threshold:.3f})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
