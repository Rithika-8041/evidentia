"""Investigation reports as a JSON-ready dict and as PDF."""
from __future__ import annotations

import io
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.assistant.assistant import ask
from app.database.models import Dataset, Incident, Note, RawRecord, Run
from app.investigation.evidence_retrieval import retrieve


def build(db: Session, incident: Incident, author: str) -> dict:
    ev = retrieve(db, incident, "")
    run, dataset = db.get(Run, incident.run_id), db.get(Dataset, incident.dataset_id)
    raw = {r.id: r for r in db.scalars(select(RawRecord).where(RawRecord.id.in_([e.raw_record_id for e in ev.events])))}
    names = {e.id: e.event_id for e in ev.events}
    summary = ask(db, incident, "What happened in this incident?")
    notes = db.scalars(select(Note).where(Note.incident_pk == incident.id).order_by(Note.created_at))
    return {
        "report": {"generated_at": datetime.now(timezone.utc).isoformat(), "generated_by": author, "tool": "Evidentia"},
        "source": {"dataset": dataset.name, "dataset_id": dataset.id, "file_sha256": dataset.sha256, "engine": run.engine, "run_id": run.id,
                   "input_hash": run.input_hash, "synthetic": dataset.source == "synthetic"},
        "incident": {"incident_id": incident.incident_id, "title": incident.title, "severity": incident.severity, "status": incident.status,
                     "confidence": incident.confidence, "escalated": not incident.suppressed, "started_at": incident.started_at.isoformat(),
                     "ended_at": incident.ended_at.isoformat(), "event_count": incident.event_count},
        "facts": incident.facts, "interpretations": incident.interpretations,
        "accounts": incident.accounts, "ip_addresses": incident.ips, "devices": incident.hosts, "resources": incident.resources,
        "timeline": [{"event_id": e.event_id, "timestamp": e.timestamp.isoformat(), "username": e.username, "source_ip": e.source_ip,
                      "event_type": e.event_type, "status": e.status, "resource": e.resource, "device": e.host, "role": ev.roles[e.id]} for e in ev.events],
        "detection_results": [{"alert_id": a.alert_id, "event_id": names[a.event_pk], "rule": a.rule, "severity": a.severity,
                               "confidence": a.confidence, "explanation": a.explanation} for a in ev.alerts],
        "correlations": [{"from": names[l.source_pk], "to": names[l.target_pk], "score": l.score, "factors": l.factors, "explanation": l.explanation} for l in ev.links],
        "engine_reasons": incident.reasons,
        "original_records": [{"event_id": e.event_id, "row_number": raw[e.raw_record_id].row_number, "record": raw[e.raw_record_id].content} for e in ev.events],
        "assistant_summary": {k: summary[k] for k in ("lead", "facts", "interpretations", "provider", "fallback_reason")},
        "limitations": incident.unknowns + ["This report describes logged activity. It does not confirm that an attack took place."],
        "next_steps": incident.next_steps,
        "notes": [{"author": n.author, "created_at": n.created_at.isoformat(), "body": n.body} for n in notes],
    }


NAVY, GREY, LINE = colors.HexColor("#16324f"), colors.HexColor("#5b6672"), colors.HexColor("#d5dbe1")
SEVERITY = {"critical": "#b3261e", "high": "#c2571a", "medium": "#9a6b00", "low": "#3b6ea5"}
MAX_ROWS = 60


def to_pdf(r: dict) -> bytes:
    base = getSampleStyleSheet()["Normal"]
    body = ParagraphStyle("body", parent=base, fontSize=9.5, leading=13.5)
    small = ParagraphStyle("small", parent=base, fontSize=7.8, leading=10, wordWrap="CJK")
    muted = ParagraphStyle("muted", parent=body, textColor=GREY, fontSize=8.5, leading=12)
    h1 = ParagraphStyle("h1", parent=base, fontName="Helvetica-Bold", fontSize=17, leading=21, textColor=NAVY)
    h2 = ParagraphStyle("h2", parent=base, fontName="Helvetica-Bold", fontSize=12, leading=15, textColor=NAVY, spaceBefore=12, spaceAfter=5)
    P = lambda text, style=body: Paragraph(escape(str(text)), style)
    cite = lambda s: Paragraph(f"• {escape(s['text'])} <font color='#5b6672' size='7.5'>[{escape(', '.join(s['events'][:8]))}"
                               f"{' +' + str(len(s['events']) - 8) if len(s['events']) > 8 else ''}]</font>", body)

    def table(header, rows, widths):
        t = Table([[P(h, ParagraphStyle("th", parent=small, fontName="Helvetica-Bold", textColor=colors.white)) for h in header]]
                  + [[P("" if c is None else c, small) for c in row] for row in rows[:MAX_ROWS]], colWidths=[w * mm for w in widths], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("LINEBELOW", (0, 1), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3), ("LEFTPADDING", (0, 0), (-1, -1), 4)]))
        return [t] + ([P(f"Showing {MAX_ROWS} of {len(rows)}. The JSON export has all of them.", muted)] if len(rows) > MAX_ROWS else [])

    i, s = r["incident"], r["source"]
    when = lambda x: x[:19].replace("T", " ")
    story = [P("Evidentia investigation report", muted), P(i["title"], h1), Spacer(1, 4),
             Paragraph(f"<b>{escape(i['incident_id'])}</b> &nbsp; Severity: <font color='{SEVERITY[i['severity']]}'><b>{i['severity'].upper()}</b></font>"
                       f" &nbsp; Status: {escape(i['status'].replace('_', ' '))}" + (f" &nbsp; Confidence: {i['confidence']:.2f}" if i["confidence"] is not None else ""), body),
             P(f"{when(i['started_at'])} to {when(i['ended_at'])} UTC, {i['event_count']} events. Engine: {s['engine']}. Dataset: {s['dataset']}"
               + (" (synthetic data)" if s["synthetic"] else "") + ".", muted)]
    if not i["escalated"]:
        story.append(P("The engine reviewed this group and did not escalate it to an incident.", body))
    story += [P("Observed facts", h2)] + [cite(f) for f in r["facts"]]
    story += [P("Possible interpretations", h2), P("These are possibilities, not findings.", muted)] + [cite(f) for f in r["interpretations"]]
    story += [P("Entities", h2)] + table(["Accounts", "IP addresses", "Devices", "Resources"],
                                         [[", ".join(r[k][:25]) or "none recorded" for k in ("accounts", "ip_addresses", "devices", "resources")]], [45, 42, 38, 49])
    story += [P("Timeline", h2)] + table(["Time (UTC)", "Event", "Account", "Source", "Activity", "Resource", "Role"],
                                         [[when(t["timestamp"]), t["event_id"], t["username"], t["source_ip"], f"{t['event_type']} {t['status']}", t["resource"], t["role"]]
                                          for t in r["timeline"]], [30, 21, 31, 25, 26, 27, 14])
    story += [P("Detection results", h2)] + [P(x, muted) for x in r["engine_reasons"]]
    story += table(["Event", "Signal", "Severity", "Why"], [[d["event_id"], d["rule"].replace("_", " "), d["severity"], d["explanation"]] for d in r["detection_results"]], [21, 32, 16, 105])
    if r["correlations"]:
        story += [P("Why the events were connected", h2)] + table(["From", "To", "Score", "Explanation"],
                                                                  [[c["from"], c["to"], f"{c['score']:.2f}", c["explanation"]] for c in r["correlations"]], [22, 22, 14, 116])
    a = r["assistant_summary"]
    story += [P("Assistant summary", h2), P(a["lead"])] + [cite(f) for f in a["facts"][:8]] + [P(f"Source: {a['provider']}. {a['fallback_reason'] or ''}", muted)]
    story += [KeepTogether([P("Uncertainty and limitations", h2)] + [P(f"• {x}") for x in r["limitations"]])]
    story += [KeepTogether([P("Recommended next steps", h2)] + [P(f"{n}. {x}") for n, x in enumerate(r["next_steps"], 1)])]
    if r["notes"]:
        story += [P("Investigation notes", h2)] + [P(f"{when(n['created_at'])} {n['author']}: {n['body']}") for n in r["notes"]]
    story += [P("Original records", h2)] + table(["Event", "Row", "Record as received"],
                                                 [[o["event_id"], o["row_number"], "; ".join(f"{k}={v}" for k, v in o["record"].items() if v is not None)] for o in r["original_records"]], [21, 13, 140])

    def footer(canvas, doc):
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(GREY)
        canvas.drawString(18 * mm, 10 * mm, f"{i['incident_id']}  |  generated {when(r['report']['generated_at'])} UTC by {r['report']['generated_by'][:40]}  |  input {s['input_hash'][:16]}")
        canvas.drawRightString(192 * mm, 10 * mm, f"Page {doc.page}")

    out = io.BytesIO()
    SimpleDocTemplate(out, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
                      title=f"Evidentia report {i['incident_id']}", author="Evidentia").build(story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()
