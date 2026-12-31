"""Evidence-based answers without a language model.

Every sentence is assembled from stored records and carries the event IDs behind it. This is the default
answer path and the fallback whenever a language model is missing, fails, or cites something that does not exist.
"""
from __future__ import annotations

import re
from collections import Counter

from app.detection.rules import RULE_LABELS
from app.investigation.evidence_retrieval import Evidence, describe, entities_in
from app.investigation.incident_reconstruction import fmt, plural

INTENTS = [  # first match wins, so specific questions come before general ones
    ("missing", r"missing|unknown|uncertain|not know|gap|limitation|insufficient"),
    ("legitimate", r"legit|benign|innocent|false positive|normal|harmless|genuine|explain it otherwise"),
    ("next", r"next|recommend|should (i|we|an analyst)|investigate|action|do now|respond"),
    ("compromised", r"compromis|hacked|breach|stolen|attack(ed|er)?\b|malicious"),
    ("connected", r"connect|correlat|linked|related to each|grouped|together"),
    ("why", r"why|reason|flag|detect|trigger|suspicious"),
    ("accounts", r"account|user|who\b|people|employee"),
    ("ips", r"\bips?\b|address|where from|origin|location"),
    ("resources", r"resource|file|folder|accessed|data\b"),
    ("events", r"which events|event ids?|evidence|support|proof|records?"),
    ("severity", r"sever|critical|priority|serious|confidence"),
    ("summary", r"what happened|summar|overview|describe|tell me|timeline|when|sequence|happen"),
]
SUGGESTED = ["What happened in this incident?", "Why was this incident flagged?", "Which events support this conclusion?",
             "Which accounts were involved?", "What evidence is missing?", "Could this activity be legitimate?",
             "What should an analyst investigate next?"]


def classify(question: str) -> str:
    q = question.lower()
    return next((name for name, pattern in INTENTS if re.search(pattern, q)), "unsupported")


def statement(text: str, events: list[str] | None = None) -> dict:
    return {"text": text, "events": list(dict.fromkeys(events or []))[:40]}


def history_statements(ev: Evidence) -> list[dict]:
    """Compare the incident's origin with what the same accounts did in the previous week."""
    out = []
    for user in ev.incident.accounts[:3]:
        past = [e for e in ev.history if e.username == user]
        now = [e for e in ev.events if e.username == user]
        if not past:
            out.append(statement(f"No earlier events for {user} in the previous 7 days, so there is no baseline to compare with.", [now[0].event_id]))
            continue
        for label, attr in (("address", "source_ip"), ("device", "host")):
            for value in dict.fromkeys(getattr(e, attr) for e in now if getattr(e, attr)):
                same = [e for e in past if getattr(e, attr) == value]
                current = [e.event_id for e in now if getattr(e, attr) == value][:3]
                out.append(statement(
                    f"{user} used {label} {value} in {plural(len(same), 'earlier event')} in the previous 7 days." if same else
                    f"{user} did not use {label} {value} in {plural(len(past), 'earlier event')} in the previous 7 days.",
                    [e.event_id for e in same[:3]] + current))
    return out[:8]


def answer(question: str, ev: Evidence) -> dict:
    inc = ev.incident
    intent, found = classify(question), entities_in(question)
    ids = [e.event_id for e in ev.events]
    facts, interpretations, unknowns, steps = [], [], [], []
    concern = [statement(i["text"], i["events"]) for i in inc.interpretations if i["kind"] == "concern"]
    alternative = [statement(i["text"], i["events"]) for i in inc.interpretations if i["kind"] == "alternative"]

    if found["event_ids"]:
        intent = "event_lookup"
        lookup = {e.event_id.upper(): e for e in ev.events}
        for wanted in dict.fromkeys(x.upper() for x in found["event_ids"]):
            if e := lookup.get(wanted):
                facts.append(statement(describe(e) + ".", [e.event_id]))
                facts += [statement(f"Flagged: {a.explanation}", [e.event_id]) for a in ev.alerts if a.event_pk == e.id]
                facts += [statement(f"Linked to {o.event_id} (score {l.score:.2f}): {l.explanation}.", [e.event_id, o.event_id])
                          for l in ev.links if e.id in (l.source_pk, l.target_pk)
                          for o in [ev.by_pk[l.target_pk if l.source_pk == e.id else l.source_pk]]][:5]
            else:
                unknowns.append(f"{wanted} is not part of this incident, so I can't describe it from this evidence.")
    elif found["ips"]:
        intent = "ip_lookup"
        for ip in dict.fromkeys(found["ips"]):
            hits = [e for e in ev.events if e.source_ip == ip or e.destination_ip == ip]
            if hits:
                kinds = Counter(f"{e.event_type} {e.status}" for e in hits)
                facts.append(statement(f"{ip} appears in {plural(len(hits), 'event')}: " + ", ".join(f"{k} ({n})" for k, n in kinds.most_common()) + ".",
                                       [e.event_id for e in hits]))
            else:
                unknowns.append(f"{ip} does not appear in this incident.")
    elif intent == "unsupported":
        unknowns = ["The stored records don't answer this question. I can describe what happened, why it was flagged, who and what "
                    "was involved, what is missing, innocent explanations and next steps."]
    elif intent == "summary":
        facts = [statement(f["text"], f["events"]) for f in inc.facts]
        interpretations = concern + alternative
    elif intent == "why":
        groups: dict[str, list] = {}
        for a in ev.alerts:
            for r in a.details.get("rules") or [a.rule]:
                groups.setdefault(r, []).append(a)
        names = {e.id: e.event_id for e in ev.events}
        for rule, items in sorted(groups.items(), key=lambda x: -len(x[1])):
            example = items[0].explanation if inc.confidence is None else ""
            facts.append(statement(f"{RULE_LABELS.get(rule, 'Unusual combination of features (model)')}: {plural(len(items), 'event')}. {example}".strip(),
                                   [names[a.event_pk] for a in items]))
        scored = [a for a in ev.alerts if a.details.get("ml_score") is not None]
        if scored:
            best = max(scored, key=lambda a: a.details["ml_score"])
            why = ", ".join(d["label"] for d in best.details["ml_drivers"])
            facts.append(statement(f"The highest model score is {best.details['ml_score']:.2f} for {names[best.event_pk]}"
                                   + (f". The values that raised it most: {why}." if why else "."), [names[best.event_pk]]))
        interpretations = concern
    elif intent == "connected":
        names = {e.id: e.event_id for e in ev.events}
        facts = [statement(f"{names[l.source_pk]} and {names[l.target_pk]} (score {l.score:.2f}): {l.explanation}.",
                           [names[l.source_pk], names[l.target_pk]]) for l in ev.links[:6]]
        if not facts:
            facts = [statement(inc.reasons[0], ids)]
            unknowns = ["The baseline engine groups by entity and time only, so there are no scored relationships."] if inc.confidence is None else \
                       ["This group has a single event, so there is nothing to connect."]
    elif intent == "events":
        alerted = [e for e in ev.events if ev.roles[e.id] == "alerted"]
        facts = [statement(f"{plural(len(alerted), 'event')} raised alerts and {len(ev.events) - len(alerted)} were added as context.", [e.event_id for e in alerted])]
        facts += [statement(describe(e) + ".", [e.event_id]) for e in ev.ranked[:10]]
    elif intent == "accounts":
        for user in inc.accounts[:12]:
            own = [e for e in ev.events if e.username == user]
            kinds = Counter(f"{e.event_type} {e.status}" for e in own)
            facts.append(statement(f"{user}: {plural(len(own), 'event')} ({', '.join(f'{k} ({n})' for k, n in kinds.most_common())}).", [e.event_id for e in own]))
        interpretations = [statement("Being listed means the account name appears in the records. It does not show who was using it.", ids[:3])]
    elif intent == "ips":
        for ip in inc.ips[:12]:
            own = [e for e in ev.events if e.source_ip == ip]
            facts.append(statement(f"{ip}: {plural(len(own), 'event')}, accounts {', '.join(sorted({e.username or 'none' for e in own})[:8])}.", [e.event_id for e in own]))
        facts += history_statements(ev)[:4]
        unknowns = ["Who operates these addresses. The log has no ownership or location data."]
    elif intent == "resources":
        for r in inc.resources[:12]:
            own = [e for e in ev.events if e.resource == r and e.event_type != "login"]
            facts.append(statement(f"{r}: {', '.join(f'{s} ({n})' for s, n in Counter(e.status for e in own).items())}.", [e.event_id for e in own]))
        if not facts:
            facts = [statement("No file or resource access is part of this incident, only logins.", ids[:3])]
    elif intent == "missing":
        unknowns = list(inc.unknowns)
        facts = history_statements(ev)[:3]
    elif intent == "legitimate":
        facts, interpretations = history_statements(ev), alternative + concern
        unknowns = inc.unknowns[:2]
    elif intent == "compromised":
        facts = [statement(f["text"], f["events"]) for f in inc.facts[1:4] or inc.facts]
        interpretations = concern + alternative
        unknowns = ["The records do not prove a compromise. That needs confirmation from the account owner or from other logs."] + inc.unknowns[:2]
    elif intent == "next":
        steps, unknowns = list(inc.next_steps), inc.unknowns[:2]
        facts = [statement(f["text"], f["events"]) for f in inc.facts[:2]]
    elif intent == "severity":
        facts = [statement(f"Severity is {inc.severity}" + (f" with group confidence {inc.confidence:.2f}. " if inc.confidence is not None else ". ")
                           + " ".join(inc.reasons), ids[:10])]
        interpretations = [statement("Severity ranks what to look at first. It is not proof of an attack.", ids[:1])]

    lead = {"summary": f"{inc.title}, {fmt(inc.started_at)} to {fmt(inc.ended_at)}.",
            "why": f"{inc.incident_id} was flagged because of the following signals.",
            "legitimate": "Possibly. The records alone can't settle it, but this is what they show.",
            "compromised": "There is not enough evidence to say so.",
            "missing": "These points cannot be answered from the records.",
            "next": "Suggested checks, most useful first.",
            "accounts": f"{plural(len(inc.accounts), 'account')} appear{'s' if len(inc.accounts) == 1 else ''} in this incident.",
            "unsupported": "I can't answer that from the evidence."}.get(intent, "From the stored records:")
    if intent in ("event_lookup", "ip_lookup") and not facts:
        lead = "The evidence is insufficient to answer that."
    return dict(intent=intent, lead=lead, facts=facts, interpretations=interpretations, unknowns=unknowns, next_steps=steps)
