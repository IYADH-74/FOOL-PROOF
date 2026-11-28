"""A detector = one or more LightGBM boosters (weighted average) + an operating
threshold chosen on validation. Stored as a small JSON spec in models/."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from foolproof import config


@dataclass
class Detector:
    name: str
    model_files: list[str]
    weights: list[float]
    threshold: float
    info: dict = field(default_factory=dict)
    _boosters: list = field(default=None, repr=False)

    def boosters(self):
        if self._boosters is None:
            import lightgbm as lgb
            self._boosters = [lgb.Booster(model_file=str(config.MODELS_DIR / f))
                              for f in self.model_files]
        return self._boosters

    def predict(self, X) -> np.ndarray:
        X = np.asarray(X, dtype=np.float32)
        if X.ndim == 1:
            X = X[None]
        return sum(w * b.predict(X) for w, b in zip(self.weights, self.boosters()))

    def abs_model_files(self) -> list[str]:
        return [str(config.MODELS_DIR / f) for f in self.model_files]

    def save(self, path: Path | None = None) -> Path:
        path = path or config.MODELS_DIR / f"{self.name}.json"
        path.write_text(json.dumps({"name": self.name, "model_files": self.model_files,
                                    "weights": self.weights, "threshold": self.threshold,
                                    "info": self.info}, indent=2), encoding="utf-8")
        return path

    @classmethod
    def load(cls, name: str) -> "Detector":
        d = json.loads((config.MODELS_DIR / f"{name}.json").read_text(encoding="utf-8"))
        return cls(d["name"], d["model_files"], d["weights"], d["threshold"], d.get("info", {}))


def baseline() -> Detector:
    m = json.loads((config.RESULTS_DIR / "baseline_metrics.json").read_text(encoding="utf-8"))
    return Detector("baseline", [config.BASELINE_MODEL.name], [1.0], m["operating_threshold"])
