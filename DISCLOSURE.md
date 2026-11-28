# Disclosure: external work FoolProof uses

Everything FoolProof depends on that we did not write during TuniHack 12.0.

## Prior project
| What | Source | Licence | How we use it |
|---|---|---|---|
| **DaOrcsEDR** (ML pipeline in `ml/`) | https://github.com/ValtrofTheLeague12/DaOrcsEDR, by ValtrofTheLeague12 and contributors | No licence file in the repository. Reused with the authors' permission; see README "Built on DaOrcsEDR" | `foolproof/train.py`, `vectorize.py`, `vectorize_jsonl.py`, `predict.py`, `mllog.py`, `download_dataset.py` were copied from `ml/` and lightly modified (marked `FoolProof:` in the code). The baseline model is trained with its `train.py` logic. |

## Dataset
| What | Source | Licence | How we use it |
|---|---|---|---|
| **EMBER2024** (Win64 train/test splits + challenge set): precomputed EMBER v3 feature records and labels, **no binaries** | https://huggingface.co/datasets/joyce8/EMBER2024 | Apache-2.0 (HuggingFace dataset card) | Training, validation, test, attack targets/donors. `demo/` redistributes a small subset of these feature records (28 test malware records, 250 benign records). |

> R. J. Joyce, G. Miller, P. Roth, R. Zak, E. Zaresky-Williams, H. Anderson, E. Raff, J. Holt.
> *EMBER2024: A Benchmark Dataset for Holistic Evaluation of Malware Classifiers.* KDD 2025.
> https://arxiv.org/abs/2506.05074

## Pre-trained models
None. All models in `models/` were trained by us from the data above, with the scripts in `scripts/`.

## Libraries (versions pinned in `requirements.txt`)
| Library | Licence | Used for |
|---|---|---|
| thrember (EMBER2024 repo, commit `0ef753e`) | Apache-2.0 | EMBER v3 feature extraction; re-vectorising attacked records; parsing PE files in the demo |
| LightGBM | MIT | All detectors and the tamper model; **TreeSHAP** explanations via `pred_contrib=True` (algorithm: Lundberg et al., *Consistent Individualized Feature Attribution for Tree Ensembles*, 2018; we do not use the `shap` package) |
| scikit-learn | BSD-3-Clause | ROC/AUC metrics; FeatureHasher (via thrember) |
| NumPy, SciPy, pandas | BSD-3-Clause | Arrays and tables |
| matplotlib | Matplotlib licence (PSF-based) | Robustness-curve PNGs |
| Streamlit | Apache-2.0 | Demo app |
| huggingface_hub | Apache-2.0 | Dataset download helper inherited from DaOrcsEDR (FoolProof's own fetcher uses plain HTTP range requests) |
| signify 0.7.1 | MIT | Authenticode parsing inside thrember |
| pefile (thrember dependency) | MIT | PE parsing inside thrember |

## Safety statement
Defensive research only. No real malware binaries were downloaded, generated, modified or
executed. All attack simulation happens on EMBER feature records. The only real
executables touched are legitimate Windows programs on the demo laptop, which are
**read** (parsed) for scoring and never executed or modified.
