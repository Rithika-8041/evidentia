"""Side-by-side evaluation of a baseline run and an Evidentia run on the same dataset."""
from __future__ import annotations

from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import Alert, Dataset, Event, GroundTruth, Incident, IncidentEvent, Run
from app.evaluation.metrics import evaluate


class ComparisonError(ValueError):
    pass


def _load(db: Session, run: Run):
    incidents = list(db.scalars(select(Incident).where(Incident.run_id == run.id).order_by(Incident.id)))
    members = defaultdict(list)
    for ipk, epk in db.execute(select(IncidentEvent.incident_pk, IncidentEvent.event_pk).join(Incident, Incident.id == IncidentEvent.incident_pk)
                               .where(Incident.run_id == run.id)):
        members[ipk].append(epk)
    alerted = set(db.scalars(select(Alert.event_pk).where(Alert.run_id == run.id)))
    return incidents, members, alerted


def _ref(i: Incident) -> dict:
    return {"id": i.id, "incident_id": i.incident_id, "title": i.title, "severity": i.severity, "suppressed": i.suppressed,
            "event_count": i.event_count, "confidence": i.confidence}


def compare(db: Session, dataset: Dataset, runs: dict[str, Run], iou: float = 0.5) -> dict:
    a, b = runs["baseline"], runs["evidentia"]
    if a.input_hash != b.input_hash or a.dataset_id != dataset.id or b.dataset_id != dataset.id:
        raise ComparisonError("The two runs did not process identical input. Run both engines again.")
    truth = {pk: {"label": l, "scenario_type": t, "scenario_id": s} for pk, l, t, s in db.execute(
        select(GroundTruth.event_pk, GroundTruth.label, GroundTruth.scenario_type, GroundTruth.scenario_id).where(GroundTruth.dataset_id == dataset.id))}
    out = {"dataset_id": dataset.id, "dataset_name": dataset.name, "input_hash": a.input_hash, "identical_input": True,
           "event_count": a.event_count, "labelled_events": len(truth), "iou_threshold": iou, "engines": {}}
    data, owner, flagged = {}, {}, {}
    for name, run in runs.items():
        incidents, members, alerted = _load(db, run)
        escalated = [i for i in incidents if not i.suppressed]
        data[name] = escalated
        owner[name] = {pk: i for i in incidents for pk in members[i.id]}
        flagged[name] = {pk for i in escalated for pk in members[i.id]}
        metrics = evaluate([members[i.id] for i in escalated], alerted, truth, iou) if truth else None
        out["engines"][name] = {
            "run_id": run.id, "created_at": run.created_at, "alerts": run.alert_count, "alerted_events": len(alerted), "incidents": run.incident_count,
            "suppressed": run.suppressed_count, "processing_ms": run.processing_ms, "stage_ms": run.stage_ms, "config": run.config, "metrics": metrics,
            "incident_list": [{**_ref(i), **(metrics["predicted_incidents"][n] if metrics else {})} for n, i in enumerate(escalated)]}

    ids = {pk: (eid, ts, u, et, st) for pk, eid, ts, u, et, st in db.execute(
        select(Event.id, Event.event_id, Event.timestamp, Event.username, Event.event_type, Event.status).where(Event.dataset_id == dataset.id))}
    only = {"baseline": flagged["baseline"] - flagged["evidentia"], "evidentia": flagged["evidentia"] - flagged["baseline"]}
    rows = []
    for engine, keys in only.items():
        for pk in sorted(keys, key=lambda k: ids[k][1])[:400]:
            eid, ts, user, kind, status = ids[pk]
            rows.append({"event_pk": pk, "event_id": eid, "timestamp": ts, "username": user, "event_type": kind, "status": status, "flagged_by": engine,
                         "label": truth.get(pk, {}).get("label"), "scenario_type": truth.get(pk, {}).get("scenario_type"),
                         "incident": _ref(owner[engine][pk])})
    out["agreement"] = {"both": len(flagged["baseline"] & flagged["evidentia"]), "only_baseline": len(only["baseline"]), "only_evidentia": len(only["evidentia"])}
    out["event_differences"] = sorted(rows, key=lambda r: r["timestamp"])
    if truth:
        cases = []
        left, right = (out["engines"][n]["metrics"]["true_incidents"] for n in ("baseline", "evidentia"))
        for x, y in zip(left, right):  # both lists are sorted by scenario_id
            case = {k: x[k] for k in ("scenario_id", "scenario_type", "events")}
            for name, item in (("baseline", x), ("evidentia", y)):
                case[name] = {"state": item["state"], "events_found": item["events_found"], "overlap": item["overlap"],
                              "incidents": [_ref(data[name][n]) for n in item["predicted_groups"]]}
            cases.append(case)
        out["attack_cases"] = cases
        benign = defaultdict(list)
        for pk, t in truth.items():
            if t["label"] in ("benign_anomaly", "ambiguous") and t["scenario_id"]:
                benign[(t["label"], t["scenario_type"], t["scenario_id"])].append(pk)
        out["other_cases"] = []
        for (label, kind, sid), keys in sorted(benign.items()):
            case = {"label": label, "scenario_type": kind, "scenario_id": sid, "events": len(keys),
                    "event_ids": [ids[k][0] for k in sorted(keys)]}
            for name in ("baseline", "evidentia"):
                refs = {owner[name][k].id: owner[name][k] for k in keys if k in owner[name]}
                case[name] = {"state": "escalated" if any(not i.suppressed for i in refs.values()) else "suppressed" if refs else "not_flagged",
                              "incidents": [_ref(i) for i in refs.values()]}
            out["other_cases"].append(case)
    for name in out["engines"]:
        if m := out["engines"][name]["metrics"]:
            m.pop("true_incidents"), m.pop("predicted_incidents")
    return out
