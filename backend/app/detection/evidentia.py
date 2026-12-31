"""Engine B: rules + ML scoring, multi-factor correlation and evidence-weighted incident selection."""
from __future__ import annotations

from collections import defaultdict
from time import perf_counter
from typing import Literal

import numpy as np
from pydantic import BaseModel, Field

from app.correlation.event_correlator import CorrelationConfig, components, correlate
from app.detection import ml_detector
from app.detection.context import ContextConfig, Timeline
from app.detection.results import AlertResult, EngineResult, GroupResult, plural
from app.detection.rules import RULE_LABELS, RuleConfig, run_rules
from app.normalisation.event_schema import EventRecord

# How strongly each rule on its own suggests something worth investigating.
RULE_WEIGHTS = {"repeated_failed_logins": 0.65, "success_after_failures": 0.75, "multi_account_ip": 0.85, "unfamiliar_ip": 0.45,
                "sensitive_access": 0.20, "after_hours": 0.20, "repeated_denials": 0.60}


class EvidentiaConfig(BaseModel):
    """Defaults come from scripts/benchmark.py --calibrate (see docs/BENCHMARK.md)."""
    context: ContextConfig = Field(default_factory=ContextConfig)
    rules: RuleConfig = Field(default_factory=RuleConfig)
    correlation: CorrelationConfig = Field(default_factory=CorrelationConfig)
    ml_model: Literal["auto", "logistic_regression", "random_forest", "off"] = "auto"
    # Calibration scored 1.0 marginally higher (0.947 vs 0.944). 0.85 is kept so that rules still count on logs
    # that look different from the training data.
    ml_weight: float = Field(0.85, ge=0, le=1)  # share of the event score that comes from the model
    alert_threshold: float = Field(0.5, ge=0.05, le=0.99)
    context_threshold: float = Field(0.35, ge=0.0, le=0.99)  # weaker events may join an incident as context
    incident_threshold: float = Field(0.65, ge=0.05, le=0.99)


def severity_for(score: float, rules: set[str], sensitive_success: bool, login_success: bool) -> str:
    """Impact and confidence together. 'Critical' needs signs of entry AND successful sensitive access."""
    entry = login_success and bool(rules & {"success_after_failures", "unfamiliar_ip", "multi_account_ip"})
    if entry and sensitive_success and score >= 0.8:
        return "critical"
    if score >= 0.75 and (entry or sensitive_success or "multi_account_ip" in rules or "success_after_failures" in rules):
        return "high"
    return "medium" if score >= 0.72 else "low"


def run_evidentia(events: list[EventRecord], cfg: EvidentiaConfig) -> EngineResult:
    if cfg.ml_model != "off":
        ml_detector.load()  # loading or first-time training is setup, not per-dataset processing time
    t0 = perf_counter()
    timeline = Timeline(events, cfg.context)
    ev, ctx = timeline.events, timeline.context
    t1 = perf_counter()

    # 1. Detection: noisy-OR over the rules, blended with the model's probability
    hits = defaultdict(list)
    for h in run_rules(timeline, cfg.rules):
        hits[h.index].append(h)
    rule_score = np.zeros(len(ev))
    for i, items in hits.items():
        rule_score[i] = 1 - np.prod([1 - RULE_WEIGHTS[r] for r in {h.rule for h in items}])
    if cfg.ml_model == "off":
        ml_score, score, model_info = None, rule_score, None
    else:
        ml_score, x, model, name = ml_detector.predict(timeline, cfg.ml_model)
        score = cfg.ml_weight * ml_score + (1 - cfg.ml_weight) * rule_score
        model_info = {"model": name, "trained_at": ml_detector.model_info()["trained_at"]}
    alerted = [int(i) for i in np.flatnonzero(score >= cfg.alert_threshold)]
    drivers = ml_detector.explain(model, x, ml_score, alerted) if ml_score is not None else {}
    alerts = []
    for i in alerted:
        items = hits.get(i, [])
        parts = [h.explanation for h in items]
        if ml_score is not None:
            why = "; ".join(d["label"] for d in drivers.get(i, []))
            parts.append(f"Model score {ml_score[i]:.2f}" + (f", mainly because of: {why}." if why else "."))
        strongest = max(items, key=lambda h: RULE_WEIGHTS[h.rule]).rule if items else "ml_detector"
        alerts.append(AlertResult(
            ev[i].key, strongest, "high" if score[i] >= 0.8 else "medium" if score[i] >= 0.6 else "low", " ".join(parts),
            confidence=round(float(score[i]), 3),
            details={"rules": sorted({h.rule for h in items}), "rule_score": round(float(rule_score[i]), 3),
                     "ml_score": None if ml_score is None else round(float(ml_score[i]), 3), "ml_drivers": drivers.get(i, []),
                     "related_events": sorted({ev[k].event_id for h in items for k in h.related})[:50]}))
    t2 = perf_counter()

    # 2. Correlation: link alerted events; weaker events may only attach to an alerted one
    alerted_set = set(alerted)
    candidates = [i for i in range(len(ev)) if i in alerted_set or score[i] >= cfg.context_threshold or i in hits]
    links = [l for l in correlate(timeline, candidates, cfg.correlation) if l[0] in alerted_set or l[1] in alerted_set]
    core = [(i, j) for i, j, _ in links if i in alerted_set and j in alerted_set]
    attach: dict[int, tuple[float, int]] = {}
    for i, j, link in links:
        for weak, strong in ((i, j), (j, i)):
            if weak not in alerted_set:  # a weak event joins its single best partner, so it can never bridge two incidents
                attach[weak] = max(attach.get(weak, (0, -1)), (link.score, strong))
    groups_idx = components(sorted(alerted_set | set(attach)), core + [(w, s) for w, (_, s) in attach.items()])
    t3 = perf_counter()

    # 3. Reconstruction: decide which groups deserve an incident
    group_of = {i: n for n, g in enumerate(groups_idx) for i in g}
    links_of = defaultdict(list)
    for i, j, link in links:
        if group_of[i] == group_of[j]:
            links_of[group_of[i]].append((i, j, link))
    groups = [_finish(g, links_of[n], ev, ctx, score, hits, alerted_set, cfg) for n, g in enumerate(groups_idx)]
    t4 = perf_counter()
    return EngineResult("evidentia", alerts, groups, {
        "context": (t1 - t0) * 1e3, "detection": (t2 - t1) * 1e3, "correlation": (t3 - t2) * 1e3,
        "reconstruction": (t4 - t3) * 1e3}, model_info)


def _finish(members, links, ev, ctx, score, hits, alerted, cfg) -> GroupResult:
    core = [i for i in members if i in alerted]
    top = sorted((float(score[i]) for i in core), reverse=True)[:5]
    rules: dict[str, int] = defaultdict(int)
    for i in core:
        for r in {h.rule for h in hits.get(i, [])}:
            rules[r] += 1
    # Confidence = strongest event + typical strength of the group + corroboration by independent events
    confidence = 0.5 * top[0] + 0.3 * float(np.mean(top)) + 0.2 * min(len(core) / 4, 1)
    suppressed = confidence < cfg.incident_threshold
    good = [i for i in members if ev[i].status == "success"]
    severity = severity_for(confidence, set(rules), any(ctx[i].sensitive for i in good), any(ev[i].event_type == "login" for i in good))
    reasons = [f"{plural(len(core), 'suspicious event')} and {plural(len(members) - len(core), 'supporting event')}, linked by {plural(len(links), 'scored relationship')}.",
               f"Strongest event score {top[0]:.2f}, group confidence {confidence:.2f} (incident threshold {cfg.incident_threshold:g})."]
    reasons += [f"{RULE_LABELS[r]}: {plural(n, 'event')}." for r, n in sorted(rules.items(), key=lambda x: -x[1])]
    if suppressed:
        reasons.append("Not escalated: the combined evidence is too weak. Kept here so the decision can be reviewed.")
    # Keep the strongest links per event; a 20-event burst would otherwise store hundreds of near-identical ones.
    kept, per_event = [], defaultdict(int)
    for i, j, link in sorted(links, key=lambda l: -l[2].score):
        if per_event[j] < 2 or per_event[i] < 1:
            kept.append(link)
            per_event[i] += 1
            per_event[j] += 1
    return GroupResult([ev[i].key for i in members], severity, reasons, links=kept,
                       context_keys=[ev[i].key for i in members if i not in alerted],
                       scores={ev[i].key: round(float(score[i]), 3) for i in members}, confidence=round(confidence, 3),
                       suppressed=suppressed, rules=dict(rules))
