"""Flow classification for CIC-IDS2017 and UNSW-NB15.

Each flow dataset gets its own model, trained on 70% of its rows and scored on the remaining 30%. The
authentication model is never used here, because its features do not exist in flow data.
"""
from __future__ import annotations

from time import perf_counter

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import FlowLabel, FlowRecord
from app.flows.adapters import FLOW_FEATURES


class FlowError(ValueError):
    pass


def _score(y, predicted) -> dict:
    p, r, f, _ = precision_recall_fscore_support(y, predicted, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[False, True]).ravel()
    return {"precision": float(p), "recall": float(r), "f1": float(f), "confusion": dict(tp=int(tp), fp=int(fp), fn=int(fn), tn=int(tn))}


def analyse(db: Session, dataset_id: int) -> dict:
    rows = db.execute(select(FlowRecord.features, FlowLabel.is_attack, FlowLabel.category)
                      .join(FlowLabel, FlowLabel.flow_id == FlowRecord.id).where(FlowRecord.dataset_id == dataset_id).order_by(FlowRecord.id)).all()
    if not rows:
        raise FlowError("This flow dataset has no labels, so there is nothing to train or evaluate on.")
    x = np.array([[r[0][f] for f in FLOW_FEATURES] for r in rows], dtype=float)
    y, categories = np.array([r[1] for r in rows]), np.array([r[2] for r in rows])
    if min(y.sum(), (~y).sum()) < 10:
        raise FlowError("At least 10 attack flows and 10 benign flows are needed for a train/test split.")
    x = np.sign(x) * np.log1p(np.abs(x))  # flow sizes span many orders of magnitude
    train, test = train_test_split(np.arange(len(y)), test_size=0.3, stratify=y, random_state=7)
    models = {"logistic_regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced")),
              "random_forest": RandomForestClassifier(n_estimators=150, min_samples_leaf=2, class_weight="balanced_subsample", random_state=7, n_jobs=-1)}
    out = {"features": FLOW_FEATURES, "train_flows": len(train), "test_flows": len(test), "attack_share": float(y.mean()), "models": {}}
    # Reference rule: flag a flow whose packet rate is above the 95th percentile of benign training flows.
    rate = FLOW_FEATURES.index("packets_per_s")
    limit = np.quantile(x[train][~y[train], rate], 0.95)
    out["models"]["packet_rate_rule"] = _score(y[test], x[test][:, rate] > limit)
    for name, model in models.items():
        start = perf_counter()
        model.fit(x[train], y[train])
        predicted = model.predict(x[test])
        out["models"][name] = {**_score(y[test], predicted), "ms": round((perf_counter() - start) * 1e3, 1)}
    forest = models["random_forest"]
    out["feature_importance"] = sorted(({"feature": f, "importance": float(v)} for f, v in zip(FLOW_FEATURES, forest.feature_importances_)),
                                       key=lambda d: -d["importance"])
    predicted = forest.predict(x[test])
    out["by_category"] = [{"category": str(c), "test_flows": int((categories[test] == c).sum()),
                           "flagged": int(predicted[categories[test] == c].sum())} for c in sorted(set(categories[test]))]
    out["caveats"] = ["Random splits of these datasets are optimistic, because flows from one attack session can land on both sides.",
                      "Addresses, timestamps and row IDs are excluded, since the attack machines in both datasets are fixed."]
    return out
