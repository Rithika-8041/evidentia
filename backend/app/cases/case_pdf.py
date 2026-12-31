"""The simple report as PDF: summary first, then one section per finding, then the evidence."""
from __future__ import annotations

import io
import json
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.cases.case_service import summary_line
from app.reporting.report_generator import GREY, LINE, NAVY, SEVERITY

MAX_EVIDENCE_ROWS = 40


def _original(record: dict) -> str:
    text = record["line"] if "line" in record else "; ".join(f"{k}={v}" for k, v in record.items() if v not in (None, ""))
    return text if len(text) <= 400 else text[:400] + "..."


def case_pdf(name: str, created_at, created_by: str, c: dict) -> bytes:
    base = getSampleStyleSheet()["Normal"]
    body = ParagraphStyle("body", parent=base, fontSize=10.5, leading=15)
    muted = ParagraphStyle("muted", parent=base, fontSize=9, leading=12.5, textColor=GREY)
    small = ParagraphStyle("small", parent=base, fontSize=7.8, leading=10, wordWrap="CJK")
    head = ParagraphStyle("head", parent=small, fontName="Helvetica-Bold", textColor=colors.white)
    h1 = ParagraphStyle("h1", parent=base, fontName="Helvetica-Bold", fontSize=20, leading=25, textColor=NAVY)
    h2 = ParagraphStyle("h2", parent=base, fontName="Helvetica-Bold", fontSize=13.5, leading=17, textColor=NAVY, spaceBefore=14, spaceAfter=5)
    h3 = ParagraphStyle("h3", parent=base, fontName="Helvetica-Bold", fontSize=10.5, leading=14, spaceBefore=7, spaceAfter=2)
    P = lambda text, style=body: Paragraph(escape(str(text)), style)
    when = lambda iso: iso[:16].replace("T", " ")
    severity = lambda s: f"<font color='{SEVERITY[s]}'><b>{s.capitalize()}</b></font>"

    def table(header, rows, widths):
        t = Table([[P(x, head) for x in header]] + [[x if isinstance(x, Paragraph) else P("" if x is None else x, small) for x in r] for r in rows],
                  colWidths=[w * mm for w in widths], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("LINEBELOW", (0, 1), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3), ("LEFTPADDING", (0, 0), (-1, -1), 4)]))
        return t

    def statement(s):
        ids = ", ".join(s["events"][:6]) + (f" and {len(s['events']) - 6} more" if len(s["events"]) > 6 else "")
        return Paragraph(f"• {escape(s['text'])} <font color='#5b6672' size='8'>[{escape(ids)}]</font>", body)

    story = [P("Evidentia security report", muted), P(name, h1), Spacer(1, 6), P(summary_line(c))]
    if c["period"]:
        story.append(P(f"{c['events']:,} events from {when(c['period']['from'])} to {when(c['period']['to'])} UTC, {c['accounts']} account(s)."
                       + (" This is made-up sample data." if c["synthetic"] else ""), muted))
    if c["incidents"]:
        story += [P("Findings", h2), table(["", "Finding", "Severity", "When (UTC)", "Events"],
                                           [[n, i["title"], Paragraph(severity(i["severity"]), small), when(i["started_at"]), i["event_count"]] for n, i in enumerate(c["incidents"], 1)], [9, 94, 20, 33, 18])]
    story += [P("Files", h2), table(["File", "Result", "SHA-256"], [[f["name"], ("" if f["used"] else "Not used. ") + f["message"], f.get("sha256") or ""] for f in c["files"]], [52, 62, 60])]
    for t in c["traffic"]:
        m = t["confusion"]
        story += [P(f"Network traffic: {t['file']}", h2),
                  P(f"{t['format']} format. A model learned from {t['train_flows']:,} flows and was tested on {t['test_flows']:,} others. "
                    f"It recognised {m['tp']:,} of {m['tp'] + m['fn']:,} attacks and wrongly flagged {m['fp']:,} of {m['fp'] + m['tn']:,} normal flows (F1 {t['f1']:.3f}).")]
        story.append(table(["Traffic type", "Flows tested", "Flagged as attack"], [[x["category"], x["test_flows"], x["flagged"]] for x in t["by_category"]], [80, 45, 49]))
    story += [KeepTogether([P("What this report can't tell you", h2)] + [P(f"• {x}") for x in c["limitations"]])]
    for n, i in enumerate(c["incidents"], 1):
        rows = i["evidence"][:MAX_EVIDENCE_ROWS]
        story += [PageBreak() if n == 1 else Spacer(1, 10),
                  KeepTogether([P(f"{n}. {i['title']}", h2), Paragraph(f"{severity(i['severity'])}, {when(i['started_at'])} to {when(i['ended_at'])} UTC", body), P("What happened", h3), statement(i["facts"][0])])]
        story += [statement(f) for f in i["facts"][1:]]
        for kind, title in (("concern", "Why it matters"), ("alternative", "It could also be harmless")):
            story += [P(title, h3)] + [P(x["text"]) for x in i["interpretations"] if x["kind"] == kind]
        story += [P("What to do", h3)] + [P(f"{k}. {x}") for k, x in enumerate(i["next_steps"], 1)]
        story += [P("Evidence", h3), table(["Event", "Time (UTC)", "Source", "Original record"],
                                           [[e["event_id"], when(e["timestamp"]) + e["timestamp"][16:19], f"{e['file']}, row {e['row']}", _original(e["original"])] for e in rows], [22, 30, 34, 88])]
        if i["event_count"] > len(rows):
            story.append(P(f"Showing {len(rows)} of {i['event_count']} events.", muted))

    def footer(canvas, doc):
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(GREY)
        canvas.drawString(18 * mm, 10 * mm, f"Evidentia, created {created_at:%Y-%m-%d %H:%M} UTC by {created_by[:40]}")
        canvas.drawRightString(192 * mm, 10 * mm, f"Page {doc.page}")

    out = io.BytesIO()
    SimpleDocTemplate(out, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm, title=f"Evidentia report: {name}",
                      author="Evidentia").build(story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()


def case_json(name: str, created_at, created_by: str, c: dict) -> bytes:
    return json.dumps({"name": name, "created_at": created_at.isoformat(), "created_by": created_by, "summary": summary_line(c), **c}, indent=2).encode()
