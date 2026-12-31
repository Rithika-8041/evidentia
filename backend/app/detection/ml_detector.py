"""ML-assisted event classification.

Leakage controls
* Training data comes from separately generated logs with reserved seeds that the generator refuses to users.
* Whole logs are assigned to train / validation / test, so parts of one incident never straddle a split.
* The labels of a dataset under investigation are never read here; this module has no database access.
* Ambiguous events are left out of training because they have no correct label.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from app.config import get_settings
from app.detection.context import ContextConfig, Timeline
from app.detection.features import NAMES, extract, phrase
from app.normalisation.event_schema import EventRecord, normalise_rows
from app.synthetic.generator import RESERVED_SEED_START, GeneratorParams, generate

TRAIN_SEEDS = [RESERVED_SEED_START + i for i in range(10)]
VALIDATION_SEEDS = [RESERVED_SEED_START + 1000 + i for i in range(4)]
TEST_SEEDS = [RESERVED_SEED_START + 2000 + i for i in range(4)]
MODEL_VERSION = 1
_lock = threading.Lock()
_cache: dict | None = None


def synthetic_events(seed: int, params: GeneratorParams | None = None) -> tuple[list[EventRecord], dict[int, dict]]:
    """Generate a log and push it through the real normaliser. Returns (events, truth by event key)."""
    rows, _ = normalise_rows(generate(params or GeneratorParams(), seed))
    good = [r for r in rows if r.event]
    return [EventRecord(key=r.row_number, **r.event) for r in good], {r.row_number: r.truth for r in good if r.truth}


def _matrix(seeds: list[int]):
    xs, ys = [], []
    for n, seed in enumerate(seeds):
        # Vary volume and attack share so the model does not learn one fixed base rate.
        params = GeneratorParams(events=[1500, 2500, 2000][n % 3], suspicious_ratio=[0.08, 0.12, 0.18][n % 3])
        events, truth = synthetic_events(seed, params)
        timeline = Timeline(events, ContextConfig())
        labels = [truth[e.key]["label"] for e in timeline.events]
        keep = np.array([l != "ambiguous" for l in labels])
        xs.append(extract(timeline)[keep])
        ys.append(np.array([l == "malicious" for l in labels])[keep])
    return np.vstack(xs), np.concatenate(ys)


def _scores(model, x, y, threshold: float) -> dict:
    p = model.predict_proba(x)[:, 1]
    return {"precision": precision_score(y, p >= threshold, zero_division=0), "recall": recall_score(y, p >= threshold),
            "f1": f1_score(y, p >= threshold), "average_precision": average_precision_score(y, p)}


def train() -> dict:
    (xt, yt), (xv, yv), (xs, ys) = (_matrix(s) for s in (TRAIN_SEEDS, VALIDATION_SEEDS, TEST_SEEDS))
    candidates = {
        "logistic_regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced")),
        "random_forest": RandomForestClassifier(n_estimators=150, min_samples_leaf=3, class_weight="balanced_subsample",
                                                random_state=7, n_jobs=1),
    }
    report = {}
    for name, model in candidates.items():
        model.fit(xt, yt)
        p = model.predict_proba(xv)[:, 1]
        threshold = max(np.arange(0.2, 0.81, 0.05), key=lambda t: f1_score(yv, p >= t))
        report[name] = {"threshold": round(float(threshold), 2), "validation": _scores(model, xv, yv, threshold),
                        "test": _scores(model, xs, ys, threshold)}
    # The winner is picked on validation data only; test scores are just reported.
    best = max(report, key=lambda n: report[n]["validation"]["average_precision"])
    info = {"version": MODEL_VERSION, "sklearn": sklearn.__version__, "features": NAMES, "selected": best, "models": report,
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "split": {"unit": "whole synthetic log", "train_logs": len(TRAIN_SEEDS), "validation_logs": len(VALIDATION_SEEDS),
                      "test_logs": len(TEST_SEEDS), "train_events": int(len(yt)), "validation_events": int(len(yv)),
                      "test_events": int(len(ys)), "train_positive_share": float(yt.mean())},
            "caveat": "Trained and tested on synthetic logs from one generator. Scores on real logs are unknown."}
    bundle = {"info": info, "models": candidates, "reference": np.median(xt[~yt], axis=0)}
    path = get_settings().model_dir
    path.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, path / "auth_detector.joblib")
    (path / "auth_detector.json").write_text(json.dumps(info, indent=2))
    return bundle


def load() -> dict:
    """Load the saved model, or train it on first use. Retrains when code or scikit-learn changed."""
    global _cache
    with _lock:
        if _cache is None:
            path = get_settings().model_dir
            try:
                info = json.loads((path / "auth_detector.json").read_text())
                current = (info["version"], info["sklearn"], info["features"]) == (MODEL_VERSION, sklearn.__version__, NAMES)
                _cache = joblib.load(path / "auth_detector.joblib") if current else train()
            except (OSError, KeyError, ValueError):
                _cache = train()
        return _cache


def retrain() -> dict:
    global _cache
    with _lock:
        _cache = train()
        return _cache


def model_info() -> dict:
    return load()["info"]


def predict(timeline: Timeline, model_name: str = "auto"):
    """Return (probabilities, feature matrix, model, chosen name)."""
    bundle = load()
    name = bundle["info"]["selected"] if model_name == "auto" else model_name
    model, x = bundle["models"][name], extract(timeline)
    return (model.predict_proba(x)[:, 1] if len(x) else np.zeros(0)), x, model, name


def explain(model, x: np.ndarray, p: np.ndarray, rows: list[int], top: int = 3) -> dict[int, list[dict]]:
    """Which observed values raised the score? Each feature is reset to its typical normal value in turn and the
    drop in probability is measured. This is a local sensitivity check, not a causal claim."""
    if not rows:
        return {}
    reference = load()["reference"]
    k = x.shape[1]
    grid = np.repeat(x[rows], k, axis=0)
    grid[np.arange(len(grid)), np.tile(np.arange(k), len(rows))] = np.tile(reference, len(rows))
    drops = p[rows][:, None] - model.predict_proba(grid)[:, 1].reshape(len(rows), k)
    out = {}
    for r, row in enumerate(rows):
        order = np.argsort(-drops[r])[:top]
        out[row] = [{"feature": NAMES[j], "label": phrase(NAMES[j], x[row, j]), "value": float(x[row, j]), "effect": round(float(drops[r, j]), 3)}
                    for j in order if drops[r, j] > 0.01]
    return out


if __name__ == "__main__":
    print(json.dumps(retrain()["info"], indent=2))
