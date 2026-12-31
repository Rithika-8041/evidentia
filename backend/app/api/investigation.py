"""Runs, incidents, comparison, assistant and reports."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import columns, get_dataset, get_incident, latest_run
from app.assistant.assistant import ask
from app.database.models import Alert, CorrelationLink, Dataset, Event, Incident, IncidentEvent, Note, Report, Run
from app.database.session import get_db
from app.evaluation.comparison import ComparisonError, compare
from app.investigation.explanation import SUGGESTED
from app.investigation.service import execute
from app.reporting.report_generator import build, to_pdf
from app.security.auth import User, audit, require

router = APIRouter(tags=["investigation"])
LONG = ("facts", "interpretations", "unknowns", "next_steps", "reasons")


class RunRequest(BaseModel):
    dataset_id: int
    engine: Literal["baseline", "evidentia"]
    config: dict | None = None


@router.post("/runs", status_code=201)
def start_run(body: RunRequest, db: Session = Depends(get_db), user: User = Depends(require("investigate"))):
    dataset = get_dataset(db, body.dataset_id, "auth_events")
    try:
        run = execute(db, dataset, body.engine, body.config, user.name)
    except ValidationError as exc:
        raise HTTPException(422, "Invalid engine settings: " + "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()[:5])) from exc
    audit(db, user, "run.execute", f"run:{run.id}", engine=body.engine, dataset_id=dataset.id)
    return columns(run)


@router.get("/runs")
def list_runs(dataset_id: int | None = None, limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db), _: User = Depends(require("read"))):
    q = select(Run, Dataset.name).join(Dataset, Dataset.id == Run.dataset_id).order_by(Run.id.desc()).limit(limit)
    if dataset_id:
        q = q.where(Run.dataset_id == dataset_id)
    return [{**columns(r, "config"), "dataset_name": n} for r, n in db.execute(q)]


@router.get("/runs/{run_id}/alerts")
def run_alerts(run_id: int, page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200), db: Session = Depends(get_db), _: User = Depends(require("read"))):
    q = select(Alert, Event.event_id).join(Event, Event.id == Alert.event_pk).where(Alert.run_id == run_id)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    return {"total": total, "items": [{**columns(a), "event_id": e} for a, e in db.execute(q.order_by(Alert.id).offset((page - 1) * page_size).limit(page_size))]}


@router.get("/incidents")
def list_incidents(dataset_id: int, engine: Literal["baseline", "evidentia"] = "evidentia", suppressed: bool = False,
                   db: Session = Depends(get_db), _: User = Depends(require("read"))):
    get_dataset(db, dataset_id, "auth_events")
    run = latest_run(db, dataset_id, engine)
    if run is None:
        return {"run": None, "items": []}
    order = func.array_position(["critical", "high", "medium", "low"], Incident.severity)
    items = db.scalars(select(Incident).where(Incident.run_id == run.id, Incident.suppressed == suppressed).order_by(order, Incident.started_at))
    return {"run": columns(run), "items": [columns(i, *LONG) for i in items]}


@router.get("/incidents/{incident_pk}")
def incident_detail(incident_pk: int, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    incident = get_incident(db, incident_pk)
    run, dataset = db.get(Run, incident.run_id), db.get(Dataset, incident.dataset_id)
    rows = db.execute(select(Event, IncidentEvent.role, IncidentEvent.score).join(IncidentEvent, IncidentEvent.event_pk == Event.id)
                      .where(IncidentEvent.incident_pk == incident_pk).order_by(Event.timestamp, Event.id)).all()
    alerts: dict[int, list] = {}
    for a in db.scalars(select(Alert).where(Alert.run_id == run.id, Alert.event_pk.in_([r[0].id for r in rows])).order_by(Alert.id)):
        alerts.setdefault(a.event_pk, []).append(columns(a))
    names = {e.id: e.event_id for e, _, _ in rows}
    links = db.scalars(select(CorrelationLink).where(CorrelationLink.incident_pk == incident_pk).order_by(CorrelationLink.score.desc()))
    return {**columns(incident), "engine": run.engine, "dataset_name": dataset.name,
            "events": [{**columns(e), "role": role, "score": score, "alerts": alerts.get(e.id, [])} for e, role, score in rows],
            "links": [{**columns(l), "source_event": names[l.source_pk], "target_event": names[l.target_pk]} for l in links],
            "notes": [columns(n) for n in db.scalars(select(Note).where(Note.incident_pk == incident_pk).order_by(Note.id))],
            "suggested_questions": SUGGESTED}


class StatusUpdate(BaseModel):
    status: Literal["open", "investigating", "needs_information", "closed_benign", "closed_escalated"]


@router.patch("/incidents/{incident_pk}")
def update_status(incident_pk: int, body: StatusUpdate, db: Session = Depends(get_db), user: User = Depends(require("investigate"))):
    incident = get_incident(db, incident_pk)
    before, incident.status = incident.status, body.status
    db.commit()
    audit(db, user, "incident.status", incident.incident_id, before=before, after=body.status)
    return {"status": incident.status}


class NoteBody(BaseModel):
    body: str = Field(min_length=1, max_length=5000)


@router.post("/incidents/{incident_pk}/notes", status_code=201)
def add_note(incident_pk: int, body: NoteBody, db: Session = Depends(get_db), user: User = Depends(require("investigate"))):
    incident = get_incident(db, incident_pk)
    text = body.body.replace("\0", "").strip()
    if not text:
        raise HTTPException(422, "The note is empty.")
    note = Note(incident_pk=incident.id, author=user.name, body=text)
    db.add(note)
    db.commit()
    audit(db, user, "incident.note", incident.incident_id)
    return columns(note)


@router.get("/comparison/{dataset_id}")
def comparison(dataset_id: int, iou: float = Query(0.5, ge=0.1, le=1.0), db: Session = Depends(get_db), _: User = Depends(require("read"))):
    dataset = get_dataset(db, dataset_id, "auth_events")
    runs = {e: latest_run(db, dataset_id, e) for e in ("baseline", "evidentia")}
    missing = [e for e, r in runs.items() if r is None]
    if missing:
        raise HTTPException(409, f"Run the {' and '.join(missing)} engine on this dataset first.")
    try:
        return compare(db, dataset, runs, iou)
    except ComparisonError as exc:
        raise HTTPException(409, str(exc)) from exc


class Question(BaseModel):
    incident_pk: int
    question: str = Field(min_length=3, max_length=500)


@router.post("/assistant/ask")
def assistant(body: Question, db: Session = Depends(get_db), user: User = Depends(require("investigate"))):
    incident = get_incident(db, body.incident_pk)
    result = ask(db, incident, body.question.replace("\0", "").strip())
    audit(db, user, "assistant.ask", incident.incident_id, provider=result["provider"])
    return result


@router.post("/incidents/{incident_pk}/reports", status_code=201)
def create_report(incident_pk: int, db: Session = Depends(get_db), user: User = Depends(require("investigate"))):
    incident = get_incident(db, incident_pk)
    report = Report(incident_pk=incident.id, content=build(db, incident, user.name), created_by=user.name)
    db.add(report)
    db.commit()
    audit(db, user, "report.create", f"report:{report.id}", incident=incident.incident_id)
    return columns(report, "content")


@router.get("/reports")
def list_reports(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    rows = db.execute(select(Report.id, Report.created_by, Report.created_at, Incident.id, Incident.incident_id, Incident.title, Incident.severity, Dataset.name)
                      .join(Incident, Incident.id == Report.incident_pk).join(Dataset, Dataset.id == Incident.dataset_id).order_by(Report.id.desc()).limit(200))
    keys = ("id", "created_by", "created_at", "incident_pk", "incident_id", "title", "severity", "dataset_name")
    return [dict(zip(keys, r)) for r in rows]


@router.get("/reports/{report_id}/download")
def download_report(report_id: int, format: Literal["pdf", "json"] = "pdf", db: Session = Depends(get_db), user: User = Depends(require("read_raw"))):
    import json
    report = db.get(Report, report_id)
    if report is None:
        raise HTTPException(404, "Report not found.")
    name = f"evidentia-{report.content['incident']['incident_id']}-report-{report_id}.{format}"
    body = to_pdf(report.content) if format == "pdf" else json.dumps(report.content, indent=2).encode()
    audit(db, user, "report.download", f"report:{report_id}", format=format)
    return Response(body, media_type=f"application/{format}", headers={"Content-Disposition": f'attachment; filename="{name}"'})
