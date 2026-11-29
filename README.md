# 🛡️ FoolProof: the malware detector that can't be fooled (easily)

**Team The Fool · TuniHack 12.0 · Detection track**

Malware authors don't just write malware anymore; they *optimise* it against detectors.
FoolProof is **AI attacker vs AI defender**:

1. **An evasion attacker** (black-box, score-only, budgeted) that disguises real malware with
   edits that keep the program working: appended data, unused sections, harmless imports,
   copied metadata, a copied certificate table...
2. **A hardened detector**, trained to survive that attacker and measured honestly on unseen data.
3. **Explanations for every verdict**, plus a **tamper alarm**: "this file looks edited to evade detection".

## Results

Every number below is written by `scripts/m6_readme.py` from the files in `results/`, which the
milestone scripts regenerate. Nothing is typed by hand.

<!-- AUTO:RESULTS -->
| Unseen data | Baseline (DaOrcsEDR recipe) | FoolProof |
|---|---|---|
| Normal test malware caught (TPR) | 95.0% | 94.8% |
| Legit test files falsely flagged (FPR) | 0.57% | 0.57% |
| Test ROC-AUC | 0.9978 | 0.9977 |
| **Malware caught under attack** (300 queries, 10 edits) | **7.6%** | **86.7%** |
| Challenge holdout caught: PE files | 66.3% | 71.9% |
| Challenge holdout caught: Win64 only | 29.8% | 29.1% |

Detection vs attack budget (baseline → FoolProof): 0q: 94.3% → 94.1% · 10q: 90.7% → 92.4% · 25q: 67.0% → 90.5% · 50q: 30.1% → 89.3% · 100q: 7.6% → 87.6% · 200q: 7.6% → 86.7% · 300q: 7.6% → 86.7%.

**Tamper alarm** (separate model, test data): flags 98.7% of attacked malware and 86.1% of edited goodware; false alarm on 1.0% of untouched legit files (AUC 0.991).

Thresholds were chosen on validation (FPR ≤ 0.5%). FoolProof = candidate `adv2_mono`, picked by validation: max validation detection under attack, s.t. clean val TPR >= baseline - 0.05. Test numbers were computed once (`scripts/m3_evaluate.py`). Sizes: 119,993 test rows, 1493 attacked test malware, 3,158 challenge-holdout files.

![robustness curve](results/attack_comparison.png)
<!-- /AUTO:RESULTS -->

**In one sentence:** a detector that catches most normal malware can be fooled almost every
time by a cheap automated attacker; adversarial training + monotone constraints keep most of
that malware caught under the same attack, with no rise in false positives on the test weeks. **What still gets
through:** real-world evasive Win64 malware from the EMBER2024 challenge set
([`docs/limitations.md`](docs/limitations.md), [`results/false_negatives.md`](results/false_negatives.md)).

## Run the demo (fresh clone, Windows, offline after install)

Needs Python 3.14 (tested 3.14.5) and git. The demo needs **no dataset**: models and a small
bundle of EMBER feature records (no binaries) are in the repo.

```powershell
git clone https://github.com/IYADH-74/FOOL-PROOF.git
cd FOOL-PROOF
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Then open http://localhost:8501:
**① Threat in action** runs the attacker live until the baseline says *benign* ·
**② FoolProof catches it** shows the same disguised file flagged, with reasons and the tamper alarm ·
**③ Legit file passes** scans a real program such as `C:\Windows\System32\notepad.exe` (read only, never executed).

Score files from the command line:

```powershell
.\.venv\Scripts\python.exe scripts\score_file.py --explain C:\Windows\System32\notepad.exe
```

## Reproduce every number

Needs ~31 GB of EMBER2024 data, stored **outside** the repo (default `..\ember_data`, override
with `$env:FOOLPROOF_DATA`). Approximate times on a 12-thread laptop:

| Step | Command | Writes | Time |
|---|---|---|---|
| M1 fetch | `powershell -ExecutionPolicy Bypass -File scripts\m1_fetch.ps1` | data (52 train weeks, 12 test weeks, challenge) | network-bound |
| M1 vectorise | `.\.venv\Scripts\python.exe scripts\m1_vectorize.py` | `X_*.npy` | ~7 min |
| M1 baseline | `.\.venv\Scripts\python.exe scripts\m1_baseline.py` | `models/baseline.txt`, `splits/`, `results/baseline_metrics.json` | ~4 min |
| raw subsets | `.\.venv\Scripts\python.exe -m foolproof.rawdump` | raw records for attack/defence | ~2 min |
| M2 attack | `.\.venv\Scripts\python.exe scripts\m2_attack.py` | `results/attack_vs_baseline.*` | <1 min |
| M3 harden | `.\.venv\Scripts\python.exe scripts\m3_harden.py` | candidates + `results/m3_selection.json` | ~22 min |
| M3 evaluate | `.\.venv\Scripts\python.exe scripts\m3_evaluate.py` | `results/comparison.*`, `attack_comparison.png` | ~2 min |
| M4 explain | `.\.venv\Scripts\python.exe scripts\m4_explain.py` | tamper model, `false_positives.md`, `false_negatives.md` | ~4 min |
| M5 bundle | `.\.venv\Scripts\python.exe scripts\m5_demo_bundle.py` | `demo/` | <1 min |
| M6 README | `.\.venv\Scripts\python.exe scripts\m6_readme.py` | this file's tables | seconds |

Splits are fixed: the official EMBER2024 test weeks are never trained on, validation is the
newest training week, and the challenge holdout is frozen in `splits/challenge_holdout.txt`.
All randomness is seeded.

## Tests

`tests/` is a pytest suite that needs only what's already committed (models, `demo/`) --
no dataset. It covers the parser against malformed/adversarial files (hand-built in-process,
never a real sample), model scoring against the demo bundle's known verdicts, explanations,
the tamper alarm, the 8 attack operators (including the monotone-columns claim itself), and
a headless UI smoke test (`streamlit.testing.v1.AppTest`) that runs the app, flips the theme,
and fires a live attack, all checked for zero exceptions.

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest tests\ -v
```

## How it works

| Piece | File | Idea |
|---|---|---|
| Threat model | [`docs/threat_model.md`](docs/threat_model.md) | What the attacker may do and why each edit keeps the program working |
| Operators | `foolproof/attack/operators.py` | 8 additive / loader-ignored edits on the **raw** EMBER record, re-vectorised by thrember (exact round-trip) |
| Attacker | `foolproof/attack/search.py` | Seeded beam hill-climbing; sees only the score; ≤ N queries, ≤ K edits |
| Hardening | `foolproof/harden.py` | Adversarial training (2 rounds, training split only) + the same edits applied to goodware + monotone constraints on 1,369 columns the attacker can only increase |
| Explanations | `foolproof/explain.py` | Exact TreeSHAP (LightGBM `pred_contrib`) grouped into 17 plain-English reasons |
| Tamper alarm | `foolproof/tamper.py` | Separate model trained on matched clean/edited pairs of the *same* files, so it learns "edited", not "malware" |
| Demo | `app.py` | Streamlit, 4 tabs, offline |

```
FoolProof/
  foolproof/   package: data, attack/, train (from DaOrcsEDR), harden, explain, tamper, model
  scripts/     one script per milestone; each regenerates its results/
  results/     json + png + md evidence (committed)
  splits/      frozen sha256 lists
  models/      trained models + JSON specs (thresholds)
  demo/        small bundle of EMBER feature records for the offline demo
  docs/        threat_model.md, limitations.md
  app.py  README.md  DISCLOSURE.md  requirements.txt
```

## Limitations (short version)

- The attack is simulated in **EMBER feature space**, an approximation of editing real binaries.
- FoolProof is robust to **the attack family it was trained against**; an adaptive attacker may do better.
- Win64 PE only. All 52 train / 12 test weeks of EMBER2024 Win64 are used, but training keeps every 3rd unique file (RAM).
- **False positives falsely accuse legit software**; each one is listed with reasons in
  [`results/false_positives.md`](results/false_positives.md). The tamper alarm can false-fire on
  unusual legit files (e.g. dual-signed Windows binaries).

Full list: [`docs/limitations.md`](docs/limitations.md).

## Built on DaOrcsEDR

FoolProof builds on **[DaOrcsEDR](https://github.com/ValtrofTheLeague12/DaOrcsEDR)** by
**ValtrofTheLeague12** and contributors: a Windows static-analysis / EDR pipeline whose `ml/`
module trains a LightGBM malware classifier on EMBER2024. Thank you!

**Taken from DaOrcsEDR (before TuniHack):** the EMBER2024 training pipeline in `ml/`:
`train.py` (dedup, time-based validation, validation-chosen threshold), `vectorize.py`,
`vectorize_jsonl.py`, `predict.py`, `mllog.py`, `download_dataset.py`, copied into
`foolproof/` with small changes marked `FoolProof:`. Our baseline is trained with that recipe.

**Built during TuniHack 12.0 (everything in this repository's history):**
- bandwidth-tolerant partial dataset fetcher (`fetch_members.py`, `remote_zip.py`) and the frozen challenge holdout;
- the challenge-set breakdown by file type (exposing that blended "challenge" scores hide Win64 performance);
- the threat model, the 8 raw-feature-space evasion operators and the budgeted black-box attacker;
- adversarial training, monotone constraints, validation-based model selection, one-shot evaluation;
- grouped TreeSHAP explanations, the tamper alarm, auto-generated FP/FN evidence;
- the Streamlit demo, `score_file.py`, all documentation.

Commit history (generated):

<!-- AUTO:HISTORY -->
- `e7d4e7d` M1: reproduce DaOrcsEDR baseline on an EMBER2024 subset, freeze challenge holdout
- `517dd84` M2: black-box evasion attacker in raw EMBER feature space + robustness curve
- `8627cfa` M3: hardened detector (adversarial training + monotone constraints), selected on validation
- `3ac1733` M4: per-verdict explanations, tamper signal, auto-generated FP/FN evidence
- `b68cab0` M5: Streamlit demo (attacker live vs baseline, FoolProof catches it, legit file passes)
- `05afa39` M6: README with script-generated results, DISCLOSURE, limitations
- `dce7d17` docs: refresh generated README history
- `09acfe5` fix: keep model files and data bundles byte-exact in git
- `dc318a5` Retrain on full EMBER2024 Win64: all 52 train weeks, all 12 test weeks
<!-- /AUTO:HISTORY -->

## Disclosure & safety

External datasets, libraries and licences: [`DISCLOSURE.md`](DISCLOSURE.md). Defensive research
only: no real malware binaries were downloaded, generated, modified or executed; attacks run on
EMBER feature records; legitimate programs are only read for scoring.
