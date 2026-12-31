"""Retrieval step of the assistant: collect the records that can answer a question about one incident."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import timedelta

from sklearn.feature_extraction.text import TfidfVectorizer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import Alert, CorrelationLink, Event, Incident, IncidentEvent


@dataclass
class Evidence:
    incident: Incident
    events: list[Event]  # every event of the incident, chronological
    roles: dict[int, str]
    alerts: list[Alert]
    links: list[CorrelationLink]
    history: list[Event] = field(default_factory=list)  # earlier events of the same accounts, outside the incident
    ranked: list[Event] = field(default_factory=list)  # incident events most relevant to the question

    @property
    def by_pk(self) -> dict[int, Event]:
        return {e.id: e for e in self.events + self.history}


def describe(e: Event) -> str:
    return (f"{e.event_id}: {e.timestamp:%Y-%m-%d %H:%M:%S} UTC, {e.username or 'no username'}, {e.event_type} {e.status}"
            f"{' on ' + e.resource if e.resource else ''}, from {e.source_ip or 'unknown address'}, device {e.host or 'not recorded'}")


def retrieve(db: Session, incident: Incident, question: str, top: int = 15, history_days: int = 7) -> Evidence:
    rows = db.execute(select(Event, IncidentEvent.role).join(IncidentEvent, IncidentEvent.event_pk == Event.id)
                      .where(IncidentEvent.incident_pk == incident.id).order_by(Event.timestamp, Event.id)).all()
    events = [r[0] for r in rows]
    keys = [e.id for e in events]
    alerts = list(db.scalars(select(Alert).where(Alert.run_id == incident.run_id, Alert.event_pk.in_(keys)).order_by(Alert.timestamp, Alert.id)))
    links = list(db.scalars(select(CorrelationLink).where(CorrelationLink.incident_pk == incident.id).order_by(CorrelationLink.score.desc())))
    history = []
    if incident.accounts:
        history = list(db.scalars(select(Event).where(
            Event.dataset_id == incident.dataset_id, Event.username.in_(incident.accounts[:20]), Event.id.not_in(keys),
            Event.timestamp < incident.started_at, Event.timestamp >= incident.started_at - timedelta(days=history_days))
            .order_by(Event.timestamp.desc()).limit(300)))
    evidence = Evidence(incident, events, {r[0].id: r[1] for r in rows}, alerts, links, history)
    evidence.ranked = rank(question, evidence, top)
    return evidence


def rank(question: str, evidence: Evidence, top: int) -> list[Event]:
    """TF-IDF similarity between the question and each event's text plus its alert explanations."""
    notes = Counter()
    text: dict[int, str] = {e.id: describe(e) for e in evidence.events}
    for a in evidence.alerts:
        text[a.event_pk] += f" {a.rule.replace('_', ' ')} {a.explanation}"
        notes[a.event_pk] += 1
    tokens = r"[A-Za-z0-9][A-Za-z0-9.\-_/]*"
    try:
        matrix = TfidfVectorizer(token_pattern=tokens, stop_words="english").fit_transform(list(text.values()) + [question])
        similarity = (matrix[:-1] @ matrix[-1].T).toarray().ravel()
    except ValueError:
        similarity = [0.0] * len(text)
    scored = {pk: float(s) for pk, s in zip(text, similarity)}
    order = sorted(evidence.events, key=lambda e: (-(scored[e.id] + 0.05 * min(notes[e.id], 3)), e.timestamp))
    return sorted(order[:top], key=lambda e: (e.timestamp, e.id))


def entities_in(question: str) -> dict[str, list[str]]:
    return {"event_ids": re.findall(r"\b(?:EVT|ROW|LINE)-\d+(?:-\d+)?(?:-R\d+)?\b", question, re.I),
            "ips": re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", question)}
