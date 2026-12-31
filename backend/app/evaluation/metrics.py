"""Evaluation metrics. The only module, with comparison.py, that is given ground truth.

Conventions
* Positive = an event whose true label is `malicious`. Predicted positive = the engine put it in an incident.
* `benign_anomaly` counts as negative: flagging it is a false positive.
* `ambiguous` events have no right answer. They are left out of every score and counted separately.
"""
from __future__ import annotations

from collections import Counter, defaultdict

import numpy as np
from scipy.optimize import linear_sum_assignment


def ratio(a: float, b: float) -> float | None:
    """None means 'undefined' (nothing to measure). It is never silently turned into 0 or 1."""
    return a / b if b else None


def f1(p: float | None, r: float | None) -> float | None:
    if p is None or r is None:
        return None
    return 2 * p * r / (p + r) if p + r else 0.0


def pairs(n: int) -> int:
    return n * (n - 1) // 2


def evaluate(groups: list[list[int]], alerted: set[int], truth: dict[int, dict], iou_threshold: float = 0.5) -> dict:
    """groups: predicted incidents as lists of event keys. truth: event key -> {label, scenario_type, scenario_id}."""
    scored = {k for k, t in truth.items() if t["label"] != "ambiguous"}
    positive = {k for k in scored if truth[k]["label"] == "malicious"}
    predicted = {k for g in groups for k in g} & scored

    # --- event detection
    tp, fp = len(predicted & positive), len(predicted - positive)
    fn = len(positive - predicted)
    tn = len(scored) - tp - fp - fn
    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    flagged = alerted & scored
    alert_p, alert_r = ratio(len(flagged & positive), len(flagged)), ratio(len(flagged & positive), len(positive))

    # --- incident matching: best one-to-one assignment by overlap
    true_groups: dict[str, set[int]] = defaultdict(set)
    for k in positive:
        true_groups[truth[k]["scenario_id"] or f"event-{k}"].add(k)
    ids = sorted(true_groups)
    pred = [set(g) & scored for g in groups]
    overlap = np.zeros((len(ids), len(groups)))
    for a, t in enumerate(ids):
        for b, g in enumerate(pred):
            both = len(true_groups[t] & g)
            overlap[a, b] = both / len(true_groups[t] | g) if both else 0
    matches = {}
    if overlap.size:
        for a, b in zip(*linear_sum_assignment(-overlap)):
            if overlap[a, b] >= iou_threshold:
                matches[ids[a]] = (int(b), float(overlap[a, b]))
    found_events = {k for g in pred for k in g}
    incidents = []
    for a, t in enumerate(ids):
        touched = [b for b in range(len(groups)) if overlap[a, b] > 0]
        state = "correct" if t in matches else "partial" if touched else "missed"
        incidents.append({"scenario_id": t, "scenario_type": truth[next(iter(true_groups[t]))]["scenario_type"], "state": state,
                          "events": len(true_groups[t]), "events_found": len(true_groups[t] & found_events),
                          "predicted_groups": touched, "matched_group": matches.get(t, (None,))[0],
                          "overlap": round(float(overlap[a].max()), 3) if overlap.size else 0.0})
    kinds = []
    for members in groups:
        labels = Counter(truth[k]["label"] for k in members if k in truth)
        distinct = {truth[k]["scenario_id"] for k in members if k in truth and truth[k]["label"] == "malicious"}
        kinds.append({"kind": "malicious" if labels["malicious"] else "ambiguous" if labels["ambiguous"] else "false_positive",
                      "labels": dict(labels), "true_incidents": sorted(x for x in distinct if x), "merged": len(distinct) > 1,
                      "scenario_types": sorted({truth[k]["scenario_type"] or "normal" for k in members if k in truth})})
    judged = sum(k["kind"] != "ambiguous" for k in kinds)
    inc_p, inc_r = ratio(len(matches), judged), ratio(len(matches), len(ids))

    # --- grouping quality
    # B-cubed: for each event, how pure and how complete is the group it landed in?
    pure, complete = [], []
    for g in pred:
        by_truth = Counter(truth[k]["scenario_id"] if k in positive else f"single-{k}" for k in g)
        for k in g:
            pure.append(by_truth[truth[k]["scenario_id"] if k in positive else f"single-{k}"] / len(g))
    group_of = {k: g for g in pred for k in g}
    for t in ids:
        for k in true_groups[t]:
            complete.append(len(group_of[k] & true_groups[t]) / len(true_groups[t]) if k in group_of else 0.0)
    group_p, group_r = ratio(sum(pure), len(pure)), ratio(sum(complete), len(complete))
    # Pairwise: of all event pairs placed together, how many truly belong together, and vice versa?
    predicted_pairs = sum(pairs(len(g)) for g in pred)
    true_pairs = sum(pairs(len(g)) for g in true_groups.values())
    good_pairs = sum(pairs(len(g & t)) for g in pred for t in true_groups.values() if g & t)
    pair_p, pair_r = ratio(good_pairs, predicted_pairs), ratio(good_pairs, true_pairs)

    ambiguous = {k for k, t in truth.items() if t["label"] == "ambiguous"}
    benign = {k for k, t in truth.items() if t["label"] == "benign_anomaly"}
    all_pred = {k for g in groups for k in g}
    by_scenario = {}
    for name in sorted({t["scenario_type"] for t in truth.values() if t["scenario_type"]}):
        keys = {k for k, t in truth.items() if t["scenario_type"] == name}
        own = [i for i in incidents if i["scenario_type"] == name]
        by_scenario[name] = {"label": truth[next(iter(keys))]["label"], "events": len(keys), "events_in_incidents": len(keys & all_pred),
                             "incidents": len(own), "correct": sum(i["state"] == "correct" for i in own),
                             "partial": sum(i["state"] == "partial" for i in own), "missed": sum(i["state"] == "missed" for i in own)}
    return {
        "detection": {"precision": precision, "recall": recall, "f1": f1(precision, recall),
                      "alert_precision": alert_p, "alert_recall": alert_r, "alert_f1": f1(alert_p, alert_r)},
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "incidents": {"true_total": len(ids), "predicted_total": len(groups), "correct": len(matches),
                      "partial": sum(i["state"] == "partial" for i in incidents), "missed": sum(i["state"] == "missed" for i in incidents),
                      "false_positive": sum(k["kind"] == "false_positive" for k in kinds), "ambiguous_only": sum(k["kind"] == "ambiguous" for k in kinds),
                      "merged": sum(k["merged"] for k in kinds), "precision": inc_p, "recall": inc_r, "f1": f1(inc_p, inc_r)},
        "grouping": {"precision": group_p, "recall": group_r, "f1": f1(group_p, group_r)},
        "pairwise": {"precision": pair_p, "recall": pair_r, "f1": f1(pair_p, pair_r), "correct_pairs": good_pairs,
                     "predicted_pairs": predicted_pairs, "true_pairs": true_pairs},
        "correlated_events": sum(len(true_groups[t] & pred[b]) for t, (b, _) in matches.items()),
        "ambiguous": {"events": len(ambiguous), "in_incidents": len(ambiguous & all_pred)},
        "benign_anomalies": {"events": len(benign), "in_incidents": len(benign & all_pred)},
        "by_scenario": by_scenario, "true_incidents": incidents, "predicted_incidents": kinds, "iou_threshold": iou_threshold,
    }
