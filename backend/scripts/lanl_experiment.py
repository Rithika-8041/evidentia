"""Does the login model work on real logins, and does training on real ones help?

    python -m scripts.lanl_experiment ~/Downloads/lanl_small.csv

Compares, on days that nothing was trained on:
  1. the rule "login from an unfamiliar computer"
  2. Evidentia's shipped model, trained on generated logs only
  3. the same kind of model trained on the earlier days of this file

The split is by time, never random: training on Tuesday to predict Monday would be cheating.
Scores are per login event. Average precision is the fairest single number here, because attacks are extremely rare.
"""
import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, precision_score, recall_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from app.detection import ml_detector
from app.detection.context import ContextConfig, Timeline
from app.detection.features import extract
from app.ingestion.csv_parser import parse_csv
from app.ingestion.upload import decode
from app.normalisation.event_schema import EventRecord, normalise_rows


MAX_ROWS = 200_000  # more than the website accepts, but still a matter of minutes


def main():
    p = argparse.ArgumentParser()
    p.add_argument("file", type=Path)
    p.add_argument("--train-share", type=float, default=0.6, help="share of attack days used for training")
    a = p.parse_args()
    rows, _ = normalise_rows(parse_csv(decode(a.file.read_bytes()), MAX_ROWS))
    good = [r for r in rows if r.event and r.truth]
    truth = {r.row_number: r.truth["label"] == "malicious" for r in good}
    timeline = Timeline([EventRecord(key=r.row_number, **r.event) for r in good], ContextConfig(business_start=0, business_end=24))
    y = np.array([truth[e.key] for e in timeline.events])
    days = np.array([e.timestamp.toordinal() for e in timeline.events])
    attack_days = sorted(set(days[y]))
    if len(attack_days) < 2:
        raise SystemExit("Attacks on at least two different days are needed. Prepare the file with more --days.")
    cut = attack_days[min(max(int(len(attack_days) * a.train_share), 1), len(attack_days) - 1)]  # first test day
    train, test = days < cut, days >= cut
    x = extract(timeline)
    rule = np.array([c.ip_new and e.event_type == "login" for e, c in zip(timeline.events, timeline.context)])
    shipped, _, _, _ = ml_detector.predict(timeline)
    info = ml_detector.model_info()

    print(f"{train.sum():,} training events with {y[train].sum()} attacks, {test.sum():,} test events with {y[test].sum()} attacks\n")
    out = {}

    def report(name, score, threshold):
        flagged = score[test] >= threshold
        out[name] = {"precision": float(precision_score(y[test], flagged, zero_division=0)), "recall": float(recall_score(y[test], flagged)),
                     "flagged": int(flagged.sum()), "average_precision": float(average_precision_score(y[test], score[test]))}
        r = out[name]
        print(f"{name:44} precision {r['precision']:.3f}  recall {r['recall']:.3f}  flagged {r['flagged']:6,}  average precision {r['average_precision']:.3f}")

    report("Rule: unfamiliar computer", rule.astype(float), 0.5)
    report("Shipped model (generated logs)", shipped, info["models"][info["selected"]]["threshold"])
    models = {"Logistic regression, trained on earlier days": make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000, class_weight="balanced")),
              "Random forest, trained on earlier days": RandomForestClassifier(n_estimators=200, min_samples_leaf=2, class_weight="balanced_subsample", random_state=7, n_jobs=-1)}
    for name, model in models.items():
        model.fit(x[train], y[train])
        report(name, model.predict_proba(x)[:, 1], 0.5)
    print(f"\n{'Guessing at random':44} average precision {y[test].mean():.4f}")
    target = a.file.with_name(a.file.stem + "_results.json")
    target.write_text(json.dumps({"train_events": int(train.sum()), "test_events": int(test.sum()), "test_attacks": int(y[test].sum()), "results": out}, indent=2))
    print(f"Saved to {target}")


if __name__ == "__main__":
    main()
