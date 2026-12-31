"""Turn an engine's event group into an incident narrative.

facts            directly readable from the records, each with the event IDs that show it
interpretations  what the facts may mean, always worded as a possibility
unknowns         what the records cannot tell us
"""
from __future__ import annotations

from collections import Counter

from app.detection.results import GroupResult, plural
from app.normalisation.event_schema import EventRecord

PATTERNS = {
    "account_entry": "Successful login after repeated failures",
    "many_accounts": "One address trying many accounts",
    "password_guessing": "Repeated failed logins",
    "new_origin": "Login from an unfamiliar address",
    "new_origin_sensitive": "Unfamiliar login followed by sensitive access",
    "access_probing": "Repeated access denials",
    "after_hours": "After-hours activity",
    "sensitive": "Sensitive resource access",
    "other": "Unusual activity",
}


def fmt(ts) -> str:
    return f"{ts:%Y-%m-%d %H:%M:%S} UTC"


def reconstruct(group: GroupResult, events: dict[int, EventRecord], sensitive_keywords: list[str]) -> dict:
    ev = sorted((events[k] for k in group.event_keys), key=lambda e: (e.timestamp, e.key))
    ids = lambda items: [e.event_id for e in items]
    logins = [e for e in ev if e.event_type == "login"]
    failed = [e for e in logins if e.status in ("failure", "denied")]
    entered = [e for e in logins if e.status == "success"]
    access = [e for e in ev if e.event_type not in ("login", "logout")]
    denied = [e for e in access if e.status in ("denied", "failure")]
    sensitive = [e for e in access if e.status == "success" and e.resource
                 and any(k.lower() in e.resource.lower() for k in sensitive_keywords if k.strip())]
    accounts = [u for u, _ in Counter(e.username for e in ev if e.username).most_common()]
    ips = [i for i, _ in Counter(e.source_ip for e in ev if e.source_ip).most_common()]
    hosts = [h for h, _ in Counter(e.host for e in ev if e.host).most_common()]
    resources = [r for r, _ in Counter(e.resource for e in access if e.resource).most_common()]
    after_failures = [s for s in entered if sum(f.username == s.username and f.source_ip == s.source_ip and f.timestamp <= s.timestamp for f in failed) >= 3]
    rules = group.rules

    facts = [{"text": f"{plural(len(ev), 'event')} from {fmt(ev[0].timestamp)} to {fmt(ev[-1].timestamp)}, involving "
                      f"{plural(len(accounts), 'account')} and {plural(len(ips), 'source address')}.",
              "events": ids([ev[0], ev[-1]] if len(ev) > 1 else ev)}]
    if failed:
        per_user = Counter(e.username or "(no username)" for e in failed)
        facts.append({"text": f"{plural(len(failed), 'failed login')}: " + ", ".join(f"{u} ({n})" for u, n in per_user.most_common(8))
                      + (f" and {len(per_user) - 8} more accounts" if len(per_user) > 8 else "") + ".", "events": ids(failed)})
    for e in entered[:6]:
        facts.append({"text": f"{e.username or 'An unnamed account'} logged in successfully from {e.source_ip or 'an unrecorded address'} at {fmt(e.timestamp)}"
                      + (f" (device or server: {e.host})." if e.host else ", with no device recorded."), "events": [e.event_id]})
    if denied:
        facts.append({"text": f"{plural(len(denied), 'denied access attempt')} on {', '.join(sorted({e.resource or '(unnamed)' for e in denied})[:6])}.", "events": ids(denied)})
    if sensitive:
        facts.append({"text": f"{plural(len(sensitive), 'successful access event')} on sensitive resources: "
                      f"{', '.join(sorted({e.resource for e in sensitive}))}.", "events": ids(sensitive)})

    # Pattern: the most specific description that the facts support
    if len({e.username for e in failed}) >= 3 and len(ips) <= 2:
        pattern = "many_accounts"
    elif after_failures:
        pattern = "account_entry"
    elif len(failed) >= 3 and not {e.source_ip for e in entered} & {f.source_ip for f in failed}:
        pattern = "password_guessing"
    elif rules.get("unfamiliar_ip") and entered:
        pattern = "new_origin_sensitive" if sensitive else "new_origin"
    elif len(denied) >= 3:
        pattern = "access_probing"
    elif rules.get("after_hours"):
        pattern = "after_hours"
    elif sensitive:
        pattern = "sensitive"
    else:
        pattern = "other"

    meaning = {
        "many_accounts": ("The failures are consistent with password spraying, where one source tries a few passwords on many accounts.",
                          "A shared network or a misconfigured service using several accounts could look similar.", failed),
        "account_entry": ("A success after several failures is consistent with a guessed password.",
                          "It is also what a legitimate user produces after forgetting a password.", failed[-3:] + after_failures[:1]),
        "password_guessing": ("The failures are consistent with password guessing. "
                              + ("The successful login came from a different address." if entered else "No successful login is part of this incident."),
                              "An expired password saved in an application can also cause repeated failures.", failed),
        "new_origin": ("The login may come from someone other than the account owner.", "Travel, a new internet provider or a VPN would explain it too.", entered),
        "new_origin_sensitive": ("Sensitive access soon after an unfamiliar login may indicate misuse of the account.",
                                 "The owner may simply be working from a new location.", entered[:2] + sensitive[:4]),
        "access_probing": ("Denials across resources may mean someone is testing what the account can reach.", "Missing permissions after a role change look the same.", denied),
        "after_hours": ("Activity at this hour may be unusual for the account.", "Overtime, on-call work or another time zone would explain it.", ev[:4]),
        "sensitive": ("The sensitive access may be outside the account's normal work.", "It may also be part of the person's role.", sensitive),
        "other": ("The combination of events is unusual compared with normal activity.", "No specific attack pattern is evident.", ev[:4]),
    }[pattern]
    interpretations = [{"text": meaning[0], "kind": "concern", "events": ids(meaning[2])[:12]},
                       {"text": meaning[1], "kind": "alternative", "events": ids(meaning[2])[:12]}]

    unknowns = ["Whether the account owner performed these actions. The log records account names, not people."]
    if no_host := [e for e in ev if e.host is None]:
        unknowns.append(f"The device used in {plural(len(no_host), 'event')} is not recorded ({', '.join(ids(no_host)[:5])}{', ...' if len(no_host) > 5 else ''}).")
    if no_ip := [e for e in ev if e.source_ip is None]:
        unknowns.append(f"The source address is missing in {plural(len(no_ip), 'event')} ({', '.join(ids(no_ip)[:5])}).")
    if entered:
        unknowns.append("Whether multi-factor authentication was used. The log has no such field.")
    if sensitive:
        unknowns.append("How much data was viewed or copied. The log records access, not volume.")
    if failed and not entered:
        unknowns.append("Whether the same source succeeded elsewhere or later, outside this dataset.")

    steps = []
    if entered or sensitive:
        steps.append(f"Contact {', '.join(accounts[:3])} through a trusted channel and ask whether they recognise the activity.")
    if ips:
        steps.append(f"Check who uses {', '.join(ips[:3])}: VPN records, office networks, other accounts seen from there.")
    if failed:
        steps.append("Check for account lockouts and for successful logins on the targeted accounts in the following days.")
    if after_failures or pattern in ("new_origin_sensitive", "new_origin"):
        steps.append("Review multi-factor records. If the owner does not recognise the login, revoke sessions and reset the password.")
    if sensitive:
        steps.append(f"Review file-server logs for {', '.join(sorted({e.resource for e in sensitive})[:3])} to see what was read or copied.")
    if denied:
        steps.append("Ask the resource owners whether this account should have access, and check for recent role changes.")
    if pattern == "after_hours":
        steps.append("Check shift schedules, on-call rosters and the account's usual working hours.")

    who = accounts[0] if len(accounts) == 1 else f"{len(accounts)} accounts" if accounts else ips[0] if ips else "unknown source"
    return dict(title=f"{PATTERNS[pattern]}: {who}", pattern=pattern, started_at=ev[0].timestamp, ended_at=ev[-1].timestamp, event_count=len(ev),
                accounts=accounts, ips=ips, hosts=hosts, resources=resources, facts=facts, interpretations=interpretations,
                unknowns=unknowns, next_steps=steps, reasons=group.reasons)
