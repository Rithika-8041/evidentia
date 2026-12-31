"""Engine A: the traditional approach. Rules raise alerts, and alerts are grouped by entity and time window."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta
from time import perf_counter
from typing import Literal

from pydantic import BaseModel, Field

from app.detection.context import ContextConfig, Timeline
from app.detection.results import AlertResult, EngineResult, GroupResult, plural
from app.detection.rules import RULE_LABELS, SEVERITIES, RuleConfig, run_rules
from app.normalisation.event_schema import EventRecord


class BaselineConfig(BaseModel):
    """Defaults are the best settings found by scripts/benchmark.py --calibrate, on the same logs used to tune Evidentia."""
    context: ContextConfig = Field(default_factory=ContextConfig)
    rules: RuleConfig = Field(default_factory=RuleConfig)
    group_window_min: float = Field(30, ge=1, le=1440)  # maximum gap between neighbouring alerts
    group_by: Literal["account", "source_ip", "time_only"] = "source_ip"
    min_incident_severity: Literal["low", "medium", "high"] = "high"


def run_baseline(events: list[EventRecord], cfg: BaselineConfig) -> EngineResult:
    t0 = perf_counter()
    timeline = Timeline(events, cfg.context)
    t1 = perf_counter()
    hits = run_rules(timeline, cfg.rules)
    ev = timeline.events
    alerts = [AlertResult(ev[h.index].key, h.rule, h.severity, h.explanation,
                          details={"related_events": [ev[i].event_id for i in h.related[:50]]}) for h in hits]
    t2 = perf_counter()

    by_event = defaultdict(list)
    for h in hits:
        by_event[h.index].append(h)
    streams: dict[str, list[int]] = defaultdict(list)
    for i in sorted(by_event):
        e = ev[i]
        entity = {"account": e.username or e.source_ip, "source_ip": e.source_ip or e.username, "time_only": "all"}[cfg.group_by]
        streams[entity].append(i)

    groups = []
    gap = timedelta(minutes=cfg.group_window_min)
    for entity, members in streams.items():
        current: list[int] = []
        for i in members + [None]:
            if current and (i is None or ev[i].timestamp - ev[current[-1]].timestamp > gap):
                groups.append(_finish(entity, current, by_event, ev, cfg))
                current = []
            if i is not None:
                current.append(i)
    groups.sort(key=lambda g: timeline.by_key[g.event_keys[0]])
    t3 = perf_counter()
    return EngineResult("baseline", alerts, groups, {"context": (t1 - t0) * 1e3, "detection": (t2 - t1) * 1e3,
                                                     "grouping": (t3 - t2) * 1e3})


def _finish(entity, members, by_event, ev, cfg) -> GroupResult:
    hits = [h for i in members for h in by_event[i]]
    rules = Counter(h.rule for h in hits)
    level = max(SEVERITIES.index(h.severity) for h in hits)
    if len(rules) >= 3:  # classic SIEM escalation: several different rules on one entity
        level = min(level + 1, 3)
    scope = {"account": f"account {entity}", "source_ip": f"address {entity}", "time_only": "any entity"}[cfg.group_by]
    reasons = [f"Alerts for {scope} with gaps of at most {cfg.group_window_min:g} min were grouped."]
    reasons += [f"{RULE_LABELS[r]}: {plural(n, 'alert')}." for r, n in rules.most_common()]
    suppressed = level < SEVERITIES.index(cfg.min_incident_severity)
    if suppressed:
        reasons.append(f"Not escalated: highest severity is below '{cfg.min_incident_severity}'.")
    return GroupResult([ev[i].key for i in members], SEVERITIES[level], reasons, suppressed=suppressed, rules=dict(rules))
