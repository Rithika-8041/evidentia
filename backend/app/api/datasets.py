"""Datasets: upload, generate, browse, trace back to the original record."""
from datetime import datetime

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from sqlalchemy import String, func, or_, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.api.deps import columns, get_dataset, latest_run
from app.database.models import Alert, Dataset, Event, FlowRecord, Incident, IncidentEvent, RawRecord, Run
from app.database.session import get_db
from app.flows.analysis import FlowError, analyse
from app.ingestion.csv_parser import ParseError
from app.ingestion.upload import ingest_file, locate, read_upload, store_events
from app.normalisation.event_schema import SchemaError
from app.security.auth import User, audit, require
from app.synthetic.generator import AMBIGUOUS, BENIGN, MALICIOUS, GeneratorParams, generate

router = APIRouter(prefix="/datasets", tags=["datasets"])


@router.get("")
def list_datasets(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    runs = {}
    for r in db.scalars(select(Run).order_by(Run.id)):
        runs.setdefault(r.dataset_id, {})[r.engine] = r.id
    return [{**columns(d), "latest_runs": runs.get(d.id, {})} for d in db.scalars(select(Dataset).order_by(Dataset.id.desc()))]


@router.get("/scenarios")
def scenarios(_: User = Depends(require("read"))):
    return {"malicious": MALICIOUS, "benign_anomaly": BENIGN, "ambiguous": AMBIGUOUS}


@router.post("/upload", status_code=201)
async def upload(file: UploadFile = File(...), name: str | None = Form(None, max_length=200), db: Session = Depends(get_db),
                 user: User = Depends(require("write"))):
    try:
        filename, content = await read_upload(file)
        dataset = await run_in_threadpool(ingest_file, db, filename, content, user.name, (name or "").strip() or None)
    except (ParseError, SchemaError) as exc:
        db.rollback()
        await run_in_threadpool(audit, db, user, "dataset.upload_rejected", None, reason=str(exc)[:300])
        raise HTTPException(422, str(exc)) from exc
    await run_in_threadpool(audit, db, user, "dataset.upload", f"dataset:{dataset.id}", filename=filename, sha256=dataset.sha256)
    return columns(dataset)


@router.post("/generate", status_code=201)
def generate_dataset(params: GeneratorParams, db: Session = Depends(get_db), user: User = Depends(require("write"))):
    try:
        rows = generate(params)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    dataset = store_events(db, rows, dict(name=f"Synthetic log, {len(rows):,} events, seed {params.seed}", source="synthetic", created_by=user.name), params.model_dump())
    audit(db, user, "dataset.generate", f"dataset:{dataset.id}", **params.model_dump())
    return columns(dataset)


@router.get("/{dataset_id}")
def dataset_detail(dataset_id: int, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return columns(get_dataset(db, dataset_id))


@router.delete("/{dataset_id}", status_code=204)
def delete_dataset(dataset_id: int, db: Session = Depends(get_db), user: User = Depends(require("delete"))):
    dataset = get_dataset(db, dataset_id)
    name = dataset.name
    db.delete(dataset)
    db.commit()
    audit(db, user, "dataset.delete", f"dataset:{dataset_id}", name=name)


@router.get("/{dataset_id}/events")
def list_events(dataset_id: int, search: str | None = Query(None, max_length=100), event_type: str | None = Query(None, max_length=64),
                status: str | None = Query(None, max_length=32), start: datetime | None = None, end: datetime | None = None,
                page: int = Query(1, ge=1, le=100_000), page_size: int = Query(50, ge=1, le=200),
                db: Session = Depends(get_db), _: User = Depends(require("read"))):
    get_dataset(db, dataset_id, "auth_events")
    q = select(Event).where(Event.dataset_id == dataset_id)
    if search:
        term = "%" + search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        q = q.where(or_(*(c.cast(String).ilike(term) for c in (Event.event_id, Event.username, Event.source_ip, Event.resource, Event.host))))
    for column, value in ((Event.event_type, event_type), (Event.status, status)):
        if value:
            q = q.where(column == value)
    if start:
        q = q.where(Event.timestamp >= start)
    if end:
        q = q.where(Event.timestamp <= end)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    facet = lambda c: list(db.scalars(select(c).where(Event.dataset_id == dataset_id).distinct().order_by(c)))
    items = db.scalars(q.order_by(Event.timestamp, Event.id).offset((page - 1) * page_size).limit(page_size))
    return {"total": total, "page": page, "page_size": page_size, "items": [columns(e) for e in items],
            "event_types": facet(Event.event_type), "statuses": facet(Event.status)}


@router.get("/{dataset_id}/rejected")
def rejected_rows(dataset_id: int, db: Session = Depends(get_db), _: User = Depends(require("read_raw"))):
    get_dataset(db, dataset_id)
    rows = db.scalars(select(RawRecord).where(RawRecord.dataset_id == dataset_id, RawRecord.outcome != "processed").order_by(RawRecord.row_number).limit(200))
    return [columns(r) for r in rows]


@router.get("/{dataset_id}/dashboard")
def dashboard(dataset_id: int, engine: str = Query("evidentia", pattern="^(baseline|evidentia)$"), db: Session = Depends(get_db),
              _: User = Depends(require("read"))):
    dataset = get_dataset(db, dataset_id, "auth_events")
    run = latest_run(db, dataset_id, engine)
    day = func.date_trunc("day", func.timezone("UTC", Event.timestamp)).label("day")
    total = dict(db.execute(select(day, func.count()).where(Event.dataset_id == dataset_id).group_by(day).order_by(day)).all())
    empty = {s: 0 for s in ("critical", "high", "medium", "low")}
    out = {"dataset": columns(dataset), "engine": engine, "run": columns(run) if run else None, "total_events": dataset.event_count,
           "suspicious_events": None, "normal_events": None, "incidents": None, "alerts_by_severity": None, "incidents_by_severity": None, "recent": []}
    suspicious = {}
    if run:
        flagged = select(Alert.event_pk).where(Alert.run_id == run.id).distinct()
        suspicious = dict(db.execute(select(day, func.count()).where(Event.id.in_(flagged)).group_by(day)).all())
        n = sum(suspicious.values())
        out.update(suspicious_events=n, normal_events=dataset.event_count - n, incidents=run.incident_count,
                   alerts_by_severity=empty | dict(db.execute(select(Alert.severity, func.count()).where(Alert.run_id == run.id).group_by(Alert.severity)).all()),
                   incidents_by_severity=empty | dict(db.execute(select(Incident.severity, func.count()).where(Incident.run_id == run.id, ~Incident.suppressed).group_by(Incident.severity)).all()))
        order = func.array_position(["critical", "high", "medium", "low"], Incident.severity)
        recent = db.scalars(select(Incident).where(Incident.run_id == run.id, ~Incident.suppressed).order_by(order, Incident.started_at.desc()).limit(6))
        out["recent"] = [columns(i, "facts", "interpretations", "unknowns", "next_steps", "reasons") for i in recent]
    out["activity"] = [{"day": d.date().isoformat(), "events": n, "suspicious": suspicious.get(d, 0) if run else None} for d, n in total.items()]
    return out


@router.get("/{dataset_id}/flows")
def list_flows(dataset_id: int, page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200), db: Session = Depends(get_db), _: User = Depends(require("read"))):
    dataset = get_dataset(db, dataset_id, "network_flow")
    rows = db.scalars(select(FlowRecord).where(FlowRecord.dataset_id == dataset_id).order_by(FlowRecord.id).offset((page - 1) * page_size).limit(page_size))
    return {"total": dataset.event_count, "items": [columns(r) for r in rows]}


@router.post("/{dataset_id}/flows/analyse")
def analyse_flows(dataset_id: int, db: Session = Depends(get_db), user: User = Depends(require("investigate"))):
    get_dataset(db, dataset_id, "network_flow")
    try:
        result = analyse(db, dataset_id)
    except FlowError as exc:
        raise HTTPException(422, str(exc)) from exc
    audit(db, user, "flows.analyse", f"dataset:{dataset_id}")
    return result


events_router = APIRouter(prefix="/events", tags=["events"])


@events_router.get("/{event_pk}")
def event_detail(event_pk: int, db: Session = Depends(get_db), user: User = Depends(require("read"))):
    event = db.get(Event, event_pk)
    if event is None:
        raise HTTPException(404, "Event not found.")
    raw = db.get(RawRecord, event.raw_record_id)
    dataset = db.get(Dataset, event.dataset_id)
    findings = []
    for engine in ("baseline", "evidentia"):
        if run := latest_run(db, event.dataset_id, engine):
            incidents = db.scalars(select(Incident).join(IncidentEvent, IncidentEvent.incident_pk == Incident.id)
                                   .where(IncidentEvent.event_pk == event_pk, Incident.run_id == run.id))
            findings.append({"engine": engine, "alerts": [columns(a) for a in db.scalars(select(Alert).where(Alert.run_id == run.id, Alert.event_pk == event_pk))],
                             "incidents": [{"id": i.id, "incident_id": i.incident_id, "title": i.title, "suppressed": i.suppressed} for i in incidents]})
    # Viewers see the normalised event but not the original record.
    source_file, file_hash, row = locate(dataset, raw.row_number)
    original = {"row_number": row, "content": raw.content, "source_file": source_file, "file_sha256": file_hash} if user.can("read_raw") else None
    return {**columns(event), "original": original, "original_restricted": original is None, "findings": findings}
