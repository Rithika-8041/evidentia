"""Database tables.

Ground truth lives in its own table (`ground_truth`). Only app/evaluation reads it. The detection
engines receive EventRecord objects, which have no label field, so labels cannot leak by accident.
"""
from datetime import datetime, timezone

from sqlalchemy import (BigInteger, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database.session import Base


def now() -> datetime:
    return datetime.now(timezone.utc)


def fk(target: str, **kw):
    return mapped_column(ForeignKey(target, ondelete="CASCADE"), index=True, **kw)


class Dataset(Base):
    __tablename__ = "datasets"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(20))  # auth_events | network_flow
    source: Mapped[str] = mapped_column(String(30))  # upload | synthetic
    filename: Mapped[str | None] = mapped_column(String(255))
    sha256: Mapped[str | None] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    raw_count: Mapped[int] = mapped_column(default=0)
    event_count: Mapped[int] = mapped_column(default=0)
    duplicate_count: Mapped[int] = mapped_column(default=0)
    rejected_count: Mapped[int] = mapped_column(default=0)
    has_ground_truth: Mapped[bool] = mapped_column(Boolean, default=False)
    quality: Mapped[dict] = mapped_column(JSONB, default=dict)
    params: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_by: Mapped[str] = mapped_column(String(80), default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class RawRecord(Base):
    """The original record exactly as received, minus any evaluation-label columns."""
    __tablename__ = "raw_records"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    dataset_id: Mapped[int] = fk("datasets.id")
    row_number: Mapped[int]
    content: Mapped[dict] = mapped_column(JSONB)
    outcome: Mapped[str] = mapped_column(String(20))  # processed | duplicate | rejected
    reason: Mapped[str | None] = mapped_column(Text)


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (UniqueConstraint("dataset_id", "event_id"),
                      Index("ix_events_dataset_ts", "dataset_id", "timestamp"))
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    dataset_id: Mapped[int] = mapped_column(ForeignKey("datasets.id", ondelete="CASCADE"))
    raw_record_id: Mapped[int] = fk("raw_records.id")
    event_id: Mapped[str] = mapped_column(String(80))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    username: Mapped[str | None] = mapped_column(String(128), index=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45))
    event_type: Mapped[str] = mapped_column(String(64))
    resource: Mapped[str | None] = mapped_column(String(512))
    status: Mapped[str] = mapped_column(String(32))
    host: Mapped[str | None] = mapped_column(String(128))
    normalisation_notes: Mapped[list] = mapped_column(JSONB, default=list)


class GroundTruth(Base):
    """EVALUATION ONLY. Never import this model outside ingestion (write) and evaluation (read)."""
    __tablename__ = "ground_truth"
    event_pk: Mapped[int] = mapped_column(ForeignKey("events.id", ondelete="CASCADE"), primary_key=True)
    dataset_id: Mapped[int] = fk("datasets.id")
    label: Mapped[str] = mapped_column(String(30))  # normal | malicious | benign_anomaly | ambiguous
    scenario_type: Mapped[str | None] = mapped_column(String(60))
    scenario_id: Mapped[str | None] = mapped_column(String(80))


class FlowRecord(Base):
    """Network flows (CIC-IDS2017 / UNSW-NB15). Kept apart from authentication events."""
    __tablename__ = "flow_records"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    dataset_id: Mapped[int] = fk("datasets.id")
    raw_record_id: Mapped[int] = fk("raw_records.id")
    row_number: Mapped[int]
    features: Mapped[dict] = mapped_column(JSONB)


class FlowLabel(Base):
    """EVALUATION / supervised training split only."""
    __tablename__ = "flow_labels"
    flow_id: Mapped[int] = mapped_column(ForeignKey("flow_records.id", ondelete="CASCADE"), primary_key=True)
    dataset_id: Mapped[int] = fk("datasets.id")
    is_attack: Mapped[bool]
    category: Mapped[str] = mapped_column(String(80))


class Run(Base):
    __tablename__ = "runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    dataset_id: Mapped[int] = fk("datasets.id")
    engine: Mapped[str] = mapped_column(String(20))  # baseline | evidentia
    config: Mapped[dict] = mapped_column(JSONB)
    input_hash: Mapped[str] = mapped_column(String(64))  # proves both engines saw identical input
    event_count: Mapped[int]
    alert_count: Mapped[int]
    incident_count: Mapped[int]
    suppressed_count: Mapped[int]
    processing_ms: Mapped[float] = mapped_column(Float)
    stage_ms: Mapped[dict] = mapped_column(JSONB)
    model_info: Mapped[dict | None] = mapped_column(JSONB)
    created_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    run_id: Mapped[int] = fk("runs.id")
    alert_id: Mapped[str] = mapped_column(String(40))
    event_pk: Mapped[int] = fk("events.id")
    rule: Mapped[str] = mapped_column(String(80))
    severity: Mapped[str] = mapped_column(String(10))
    confidence: Mapped[float | None] = mapped_column(Float)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    username: Mapped[str | None] = mapped_column(String(128))
    explanation: Mapped[str] = mapped_column(Text)
    details: Mapped[dict] = mapped_column(JSONB, default=dict)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    run_id: Mapped[int] = fk("runs.id")
    dataset_id: Mapped[int] = fk("datasets.id")
    incident_id: Mapped[str] = mapped_column(String(40))
    title: Mapped[str] = mapped_column(String(300))
    pattern: Mapped[str] = mapped_column(String(60))
    severity: Mapped[str] = mapped_column(String(10))
    confidence: Mapped[float | None] = mapped_column(Float)
    suppressed: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(30), default="open")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    event_count: Mapped[int]
    accounts: Mapped[list] = mapped_column(JSONB)
    ips: Mapped[list] = mapped_column(JSONB)
    hosts: Mapped[list] = mapped_column(JSONB)
    resources: Mapped[list] = mapped_column(JSONB)
    reasons: Mapped[list] = mapped_column(JSONB)
    facts: Mapped[list] = mapped_column(JSONB)
    interpretations: Mapped[list] = mapped_column(JSONB)
    unknowns: Mapped[list] = mapped_column(JSONB)
    next_steps: Mapped[list] = mapped_column(JSONB)


class IncidentEvent(Base):
    __tablename__ = "incident_events"
    incident_pk: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True)
    event_pk: Mapped[int] = mapped_column(ForeignKey("events.id", ondelete="CASCADE"), primary_key=True, index=True)
    role: Mapped[str] = mapped_column(String(10))  # alerted | context
    score: Mapped[float | None] = mapped_column(Float)


class CorrelationLink(Base):
    __tablename__ = "correlation_links"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    incident_pk: Mapped[int] = fk("incidents.id")
    source_pk: Mapped[int] = mapped_column(ForeignKey("events.id", ondelete="CASCADE"))
    target_pk: Mapped[int] = mapped_column(ForeignKey("events.id", ondelete="CASCADE"))
    score: Mapped[float] = mapped_column(Float)
    factors: Mapped[dict] = mapped_column(JSONB)
    explanation: Mapped[str] = mapped_column(Text)


class Note(Base):
    __tablename__ = "notes"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_pk: Mapped[int] = fk("incidents.id")
    author: Mapped[str] = mapped_column(String(80))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_pk: Mapped[int] = fk("incidents.id")
    content: Mapped[dict] = mapped_column(JSONB)
    created_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Case(Base):
    """One simple report: the files someone uploaded together and everything that was found in them."""
    __tablename__ = "cases"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    dataset_id: Mapped[int | None] = mapped_column(ForeignKey("datasets.id", ondelete="SET NULL"), index=True)
    content: Mapped[dict] = mapped_column(JSONB)
    created_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Account(Base):
    __tablename__ = "accounts"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True)
    password_hash: Mapped[str] = mapped_column(String(200))  # salted scrypt, never the password itself
    role: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class LoginSession(Base):
    __tablename__ = "login_sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[int] = fk("accounts.id")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    actor: Mapped[str] = mapped_column(String(80))
    role: Mapped[str] = mapped_column(String(20))
    action: Mapped[str] = mapped_column(String(80))
    target: Mapped[str | None] = mapped_column(String(200))
    details: Mapped[dict] = mapped_column(JSONB, default=dict)
