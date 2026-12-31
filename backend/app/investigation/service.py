"""Runs an engine on a stored dataset and saves everything it produced."""
from __future__ import annotations

import hashlib
import threading

from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from app.database.models import (Alert, CorrelationLink, Dataset, Event, Incident, IncidentEvent, Run)
from app.detection.baseline import BaselineConfig, run_baseline
from app.detection.evidentia import EvidentiaConfig, run_evidentia
from app.investigation.incident_reconstruction import reconstruct
from app.normalisation.event_schema import EventRecord

ENGINES = {"baseline": (BaselineConfig, run_baseline), "evidentia": (EvidentiaConfig, run_evidentia)}
_running = threading.Semaphore(2)  # a small guard, so repeated clicks cannot exhaust the machine


def load_events(db: Session, dataset_id: int) -> list[EventRecord]:
    rows = db.execute(select(Event.id, Event.event_id, Event.timestamp, Event.username, Event.source_ip, Event.destination_ip,
                             Event.event_type, Event.resource, Event.status, Event.host)
                      .where(Event.dataset_id == dataset_id).order_by(Event.timestamp, Event.id))
    return [EventRecord(*r) for r in rows]


def input_hash(events: list[EventRecord]) -> str:
    digest = hashlib.sha256()
    for e in events:
        digest.update(repr((e.key, e.event_id, e.timestamp.isoformat(), e.username, e.source_ip, e.destination_ip, e.event_type,
                            e.resource, e.status, e.host)).encode())
    return digest.hexdigest()


def execute(db: Session, dataset: Dataset, engine: str, config: dict | None, actor: str) -> Run:
    config_type, runner = ENGINES[engine]
    cfg = config_type(**(config or {}))
    events = load_events(db, dataset.id)
    with _running:
        result = runner(events, cfg)
    run = Run(dataset_id=dataset.id, engine=engine, config=cfg.model_dump(), input_hash=input_hash(events), event_count=len(events),
              alert_count=len(result.alerts), incident_count=len(result.incidents), suppressed_count=len(result.groups) - len(result.incidents),
              processing_ms=round(sum(result.stage_ms.values()), 2), stage_ms={k: round(v, 2) for k, v in result.stage_ms.items()},
              model_info=result.model_info, created_by=actor)
    db.add(run)
    db.flush()
    by_key = {e.key: e for e in events}
    prefix = "B" if engine == "baseline" else "E"
    if result.alerts:
        db.execute(insert(Alert), [dict(run_id=run.id, alert_id=f"ALT-{prefix}{run.id}-{n:05d}", event_pk=a.event_key, rule=a.rule,
                                        severity=a.severity, confidence=a.confidence, timestamp=by_key[a.event_key].timestamp,
                                        username=by_key[a.event_key].username, explanation=a.explanation, details=a.details)
                                   for n, a in enumerate(result.alerts, start=1)])
    members, links, counters = [], [], {False: 0, True: 0}
    for g in result.groups:
        counters[g.suppressed] += 1
        code = "SUP" if g.suppressed else "INC"
        incident = Incident(run_id=run.id, dataset_id=dataset.id, incident_id=f"{code}-{prefix}{run.id}-{counters[g.suppressed]:04d}",
                            severity=g.severity, confidence=g.confidence, suppressed=g.suppressed,
                            **reconstruct(g, by_key, cfg.context.sensitive_keywords))
        db.add(incident)
        db.flush()
        context = set(g.context_keys)
        members += [dict(incident_pk=incident.id, event_pk=k, role="context" if k in context else "alerted", score=g.scores.get(k))
                    for k in g.event_keys]
        links += [dict(incident_pk=incident.id, source_pk=l.source_key, target_pk=l.target_key, score=l.score, factors=l.factors,
                       explanation=l.explanation) for l in g.links]
    if members:
        db.execute(insert(IncidentEvent), members)
    if links:
        db.execute(insert(CorrelationLink), links)
    db.commit()
    return run
