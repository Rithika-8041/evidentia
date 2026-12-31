"""The simple flow: several files in, one evidence report out."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.models import Alert, Case, Dataset, Event, Incident, IncidentEvent, RawRecord, Run
from app.flows.analysis import FlowError, analyse
from app.ingestion.csv_parser import ParseError
from app.ingestion.upload import ParsedFile, file_meta, locate, parse_file, store_events, store_files, store_flows
from app.investigation.service import execute
from app.synthetic.generator import GeneratorParams, generate

ORDER = ["critical", "high", "medium", "low"]
MAX_INCIDENTS, MAX_EVIDENCE = 100, 200  # keeps a report readable; what is left out is stated in the report


def create_case(db: Session, uploads: list[tuple[str, bytes]], unreadable: list[dict], actor: str, name: str | None = None) -> Case:
    """Process what can be processed. A bad file is reported, it does not stop the others."""
    files, events, flows = list(unreadable), [], []
    for filename, content in uploads:
        try:
            parsed = parse_file(filename, content)
            (flows if parsed.adapter else events).append(parsed)
        except ParseError as exc:
            files.append({"name": filename, "used": False, "message": str(exc)})
    dataset, traffic = None, []
    if events:
        dataset, files = _store_event_files(db, events, files, actor, name)
    for f in flows:
        entry, note = _analyse_flow_file(db, f, actor)
        files.append(note)
        if entry:
            traffic.append(entry)
    if dataset is None and not traffic:
        raise ParseError(" ".join(f"{f['name']}: {f['message']}" for f in files) or "No files were uploaded.")
    title = name or " and ".join([f["name"] for f in files if f["used"]][:2]) + (f" and {sum(f['used'] for f in files) - 2} more" if sum(f["used"] for f in files) > 2 else "")
    return _save(db, title, dataset, files, traffic, actor)


def create_sample_case(db: Session, actor: str) -> Case:
    params = GeneratorParams()
    dataset = store_events(db, generate(params), dict(name="Sample log", source="synthetic", created_by=actor), params.model_dump())
    note = {"name": "Sample log (made-up data)", "used": True, "sha256": None, "message": f"{dataset.event_count:,} events read."}
    return _save(db, "Sample log", dataset, [note], [], actor)


def _store_event_files(db, events: list[ParsedFile], files, actor, name):
    try:
        dataset, problems = store_files(db, events, actor, name)
    except ParseError as exc:
        db.rollback()
        return None, files + [{"name": f.name, "used": False, "message": str(exc)} for f in events]
    used = {f["name"]: f for f in dataset.quality["files"]}
    for f in events:
        if f.name in problems:
            files.append({"name": f.name, "used": False, "message": problems[f.name]})
        else:
            left_out = used[f.name]["rows"] - used[f.name]["events"]
            files.append({"name": f.name, "used": True, "sha256": f.sha256, "message": f"{used[f.name]['events']:,} events read"
                          + (f", {left_out:,} duplicate or unreadable rows left out." if left_out else ".")})
    return dataset, files


def _analyse_flow_file(db, f: ParsedFile, actor):
    try:
        dataset = store_flows(db, f.rows, f.adapter, file_meta(f, actor))
    except ParseError as exc:
        db.rollback()
        return None, {"name": f.name, "used": False, "message": str(exc)}
    note = {"name": f.name, "used": True, "sha256": f.sha256, "message": f"{dataset.event_count:,} network flows read."}
    try:
        result = analyse(db, dataset.id)
    except FlowError as exc:
        return None, note | {"used": False, "message": f"{f.adapter.name} network traffic, but it could not be analysed. {exc}"}
    forest = result["models"]["random_forest"]
    return {"file": f.name, "format": f.adapter.name, "flows": dataset.event_count, "train_flows": result["train_flows"], "test_flows": result["test_flows"],
            "precision": forest["precision"], "recall": forest["recall"], "f1": forest["f1"], "confusion": forest["confusion"], "by_category": result["by_category"]}, note


def _save(db, title, dataset, files, traffic, actor) -> Case:
    run = execute(db, dataset, "evidentia", None, actor) if dataset else None
    case = Case(name=title[:200], dataset_id=dataset.id if dataset else None, content=build(db, dataset, run, files, traffic), created_by=actor)
    db.add(case)
    db.commit()
    return case


def build(db: Session, dataset: Dataset | None, run: Run | None, files: list[dict], traffic: list[dict]) -> dict:
    out = {"files": files, "traffic": traffic, "events": 0, "incidents": [], "incident_total": 0, "severities": dict.fromkeys(ORDER, 0),
           "not_escalated": 0, "period": None, "accounts": 0, "limitations": [], "synthetic": bool(dataset and dataset.source == "synthetic")}
    if dataset:
        first, last, people = db.execute(select(func.min(Event.timestamp), func.max(Event.timestamp), func.count(func.distinct(Event.username)))
                                         .where(Event.dataset_id == dataset.id)).one()
        incidents = sorted(db.scalars(select(Incident).where(Incident.run_id == run.id, ~Incident.suppressed)), key=lambda i: (ORDER.index(i.severity), i.started_at))
        for i in incidents:
            out["severities"][i.severity] += 1
        out |= {"events": dataset.event_count, "accounts": people, "period": {"from": first.isoformat(), "to": last.isoformat()}, "run_id": run.id,
                "input_hash": run.input_hash, "incident_total": len(incidents), "not_escalated": run.suppressed_count,
                "incidents": [_incident(db, dataset, i) for i in incidents[:MAX_INCIDENTS]]}
        if last - first < timedelta(hours=24):
            out["limitations"].append("The log covers less than 24 hours. That is too short to recognise logins from unfamiliar addresses.")
        if not people:
            out["limitations"].append("The log contains no account names, so activity could only be compared by address.")
        if len(incidents) > MAX_INCIDENTS:
            out["limitations"].append(f"Only the {MAX_INCIDENTS} most severe of {len(incidents)} findings are listed.")
        out["limitations"] += ["The login model works on real logs but was trained on generated ones, because it needs logs in which every attack is already marked. It can miss things or raise false alarms, so a person must check every finding.",
                               "Times without a time zone were read as UTC."]
    if traffic:
        out["limitations"].append("Network results show how well attacks could be recognised in a file that already names them. They are not findings about new, unlabelled traffic.")
    if not all(f["used"] for f in files):
        out["limitations"].append("Some files could not be used. Nothing in this report is based on them.")
    return out


def _incident(db: Session, dataset: Dataset, i: Incident) -> dict:
    rows = db.execute(select(Event, RawRecord).join(IncidentEvent, IncidentEvent.event_pk == Event.id).join(RawRecord, RawRecord.id == Event.raw_record_id)
                      .where(IncidentEvent.incident_pk == i.id).order_by(Event.timestamp, Event.id).limit(MAX_EVIDENCE)).all()
    why: dict[int, str] = {}
    for a in db.scalars(select(Alert).where(Alert.run_id == i.run_id, Alert.event_pk.in_([e.id for e, _ in rows]))):
        why[a.event_pk] = a.explanation
    evidence = []
    for e, raw in rows:
        name, _, row = locate(dataset, raw.row_number)
        evidence.append({"event_id": e.event_id, "timestamp": e.timestamp.isoformat(), "username": e.username, "source_ip": e.source_ip, "event_type": e.event_type,
                         "status": e.status, "resource": e.resource, "file": name, "row": raw.content.get("line_number", row) if isinstance(raw.content, dict) else row,
                         "original": raw.content, "why": why.get(e.id)})
    return {"id": i.id, "incident_id": i.incident_id, "title": i.title, "severity": i.severity, "started_at": i.started_at.isoformat(), "ended_at": i.ended_at.isoformat(),
            "event_count": i.event_count, "accounts": i.accounts, "ips": i.ips, "facts": i.facts, "interpretations": i.interpretations, "unknowns": i.unknowns,
            "next_steps": i.next_steps, "evidence": evidence}


def summary_line(c: dict) -> str:
    n, s = c["incident_total"], c["severities"]
    if c["events"] and not n:
        return "Nothing suspicious was found in these logs."
    if n:
        urgent = s["critical"] + s["high"]
        return f"{n} suspicious {'activity was' if n == 1 else 'activities were'} found" + (f", {urgent} of them need{'s' if urgent == 1 else ''} attention first." if urgent else ". None of them is urgent.")
    return "Network traffic was analysed. No login logs were included."
