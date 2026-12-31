"""Rule-based detection. Used on its own by the baseline and as one signal among several by Evidentia."""
from __future__ import annotations

from dataclasses import dataclass, field

from pydantic import BaseModel, Field

from app.detection.context import Timeline

SEVERITIES = ["low", "medium", "high", "critical"]
RULE_LABELS = {
    "repeated_failed_logins": "Repeated failed logins",
    "success_after_failures": "Unusual login: success after failures",
    "multi_account_ip": "Unusual login: one address, many accounts",
    "unfamiliar_ip": "Unfamiliar IP address",
    "sensitive_access": "Sensitive resource access",
    "after_hours": "After-hours access",
    "repeated_denials": "Repeated access denials",
}


class RuleConfig(BaseModel):
    failed_login_threshold: int = Field(4, ge=2, le=100)
    failed_login_window_min: float = Field(15, ge=1, le=1440)
    success_after_failures_threshold: int = Field(4, ge=1, le=100)
    multi_account_threshold: int = Field(4, ge=2, le=100)
    multi_account_window_min: float = Field(30, ge=1, le=1440)
    denial_threshold: int = Field(4, ge=2, le=100)
    denial_window_min: float = Field(15, ge=1, le=1440)


@dataclass
class RuleHit:
    index: int  # position in Timeline.events
    rule: str
    severity: str
    explanation: str
    related: list[int] = field(default_factory=list)


def _bursts(timeline: Timeline, series: str, entity: str, anchors: list[int], window: float, minimum: int):
    """Yield every maximal set of events that lies inside some window holding at least `minimum` events."""
    members: list[int] = []
    for i in anchors:
        inside = timeline.window(series, entity, timeline.events[i].timestamp, window)
        if len(inside) >= minimum:
            if members and inside[0] > members[-1]:
                yield members
                members = []
            members += [x for x in inside if not members or x > members[-1]]
    if members:
        yield members


def run_rules(timeline: Timeline, cfg: RuleConfig) -> list[RuleHit]:
    ev, ctx = timeline.events, timeline.context
    hits: list[RuleHit] = []
    users = sorted({e.username for e in ev if e.username})
    ips = sorted({e.source_ip for e in ev if e.source_ip})

    # 1. Repeated failed logins on one account
    for user in users:
        anchors = timeline._index.get(("user_fail", user), ([], []))[1]
        for burst in _bursts(timeline, "user_fail", user, anchors, cfg.failed_login_window_min, cfg.failed_login_threshold):
            severity = "high" if len(burst) >= 2 * cfg.failed_login_threshold else "medium"
            text = (f"{len(burst)} failed logins for {user} between {ev[burst[0]].timestamp:%Y-%m-%d %H:%M:%S} and "
                    f"{ev[burst[-1]].timestamp:%H:%M:%S} UTC (threshold {cfg.failed_login_threshold} in {cfg.failed_login_window_min:g} min).")
            hits += [RuleHit(i, "repeated_failed_logins", severity, text, burst) for i in burst]

    # 2a. Successful login right after a series of failures
    for i, e in enumerate(ev):
        if e.event_type == "login" and e.status == "success" and e.username:
            failures = timeline.window("user_fail", e.username, e.timestamp, cfg.failed_login_window_min)
            if len(failures) >= cfg.success_after_failures_threshold:
                hits.append(RuleHit(i, "success_after_failures", "high",
                                    f"Login for {e.username} succeeded after {len(failures)} failures in the previous "
                                    f"{cfg.failed_login_window_min:g} min.", failures + [i]))

    # 2b. One address failing against many accounts
    for ip in ips:
        anchors = timeline._index.get(("ip_fail", ip), ([], []))[1]
        flagged: dict[int, set[str]] = {}
        for i in anchors:
            inside = timeline.window("ip_fail", ip, ev[i].timestamp, cfg.multi_account_window_min)
            accounts = {ev[j].username for j in inside if ev[j].username}
            if len(accounts) >= cfg.multi_account_threshold:
                for j in inside:
                    flagged.setdefault(j, set()).update(accounts)
        related = sorted(flagged)
        for j, accounts in flagged.items():
            hits.append(RuleHit(j, "multi_account_ip", "high",
                                f"{ip} failed to log in to at least {len(accounts)} different accounts within "
                                f"{cfg.multi_account_window_min:g} min.", related))

    # 6. Repeated denials on one account
    for user in users:
        anchors = timeline._index.get(("user_denied", user), ([], []))[1]
        for burst in _bursts(timeline, "user_denied", user, anchors, cfg.denial_window_min, cfg.denial_threshold):
            targets = {ev[i].resource for i in burst}
            text = (f"{len(burst)} access denials for {user} across {len(targets)} resource(s) "
                    f"(threshold {cfg.denial_threshold} in {cfg.denial_window_min:g} min).")
            hits += [RuleHit(i, "repeated_denials", "medium", text, burst) for i in burst]

    # 3, 4, 5. Single-event rules
    for i, (e, c) in enumerate(zip(ev, ctx)):
        if c.ip_new and e.event_type == "login" and e.status == "success":
            hits.append(RuleHit(i, "unfamiliar_ip", "medium", f"{e.username} logged in from {e.source_ip}, {'an' if timeline.origin_noun == 'address' else 'a'} {timeline.origin_noun} not "
                                f"seen for this account before the last {timeline.config.novelty_hours:g} h."))
        if c.sensitive:
            unusual = c.resource_new and c.history_ok
            hits.append(RuleHit(i, "sensitive_access", "medium" if unusual else "low",
                                f"{e.username or e.source_ip} touched sensitive resource {e.resource}"
                                + (", which this account had not used before." if unusual else ".")))
        if c.after_hours and e.event_type != "logout" and e.status == "success":
            hits.append(RuleHit(i, "after_hours", "low", f"Activity at {e.timestamp:%H:%M} UTC, outside "
                                f"{timeline.config.business_start:02d}:00-{timeline.config.business_end:02d}:00."))
    hits.sort(key=lambda h: (h.index, h.rule))
    return hits
