"""Behavioural context for every event, shared by the rules of both engines and by the ML features.

Both engines get the same context so that a difference in results comes from the approach, not from one
engine being denied information.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import timedelta

from pydantic import BaseModel, Field

from app.normalisation.event_schema import EventRecord

DEFAULT_SENSITIVE = ["payroll", "ledger", "employee-records", "secrets", "customer-db", "admin-console",
                     "confidential", "shadow", "credentials", "password", "backup"]


class ContextConfig(BaseModel):
    business_start: int = Field(6, ge=0, le=23)
    business_end: int = Field(19, ge=1, le=24)
    sensitive_keywords: list[str] = Field(default_factory=lambda: list(DEFAULT_SENSITIVE), max_length=100)
    learning_hours: float = Field(24, ge=0, le=720)  # history needed before an address can count as new
    novelty_hours: float = Field(24, ge=1, le=720)  # how long a new address stays unfamiliar


@dataclass(slots=True)
class EventContext:
    after_hours: bool
    weekend: bool
    sensitive: bool
    history_ok: bool  # enough history exists to judge novelty
    ip_new: bool
    host_new: bool
    resource_new: bool
    user_prior: int
    shared_ip: bool  # an address many people routinely use, for example an office gateway
    shared_host: bool  # a server that many accounts reach from many addresses, not one person's device


class Timeline:
    """Sorted events plus fast 'who did what within N minutes' lookups."""

    def __init__(self, events: list[EventRecord], config: ContextConfig):
        self.config = config
        self.events = sorted(events, key=lambda e: (e.timestamp, e.key))
        # Some logs, such as Windows domain logs, name the source computer and never an address. There, the computer is
        # the origin. This applies only when no event has an address, so logs with a few gaps are not affected.
        self.origin_noun = "address"
        if self.events and not any(e.source_ip for e in self.events) and any(e.host for e in self.events):
            self.origin_noun = "computer"
            self.events = [replace(e, source_ip=e.host) for e in self.events]
        self.by_key = {e.key: i for i, e in enumerate(self.events)}
        self._index: dict[tuple, tuple[list, list[int]]] = defaultdict(lambda: ([], []))
        self.context = self._build()

    @staticmethod
    def is_login_failure(e: EventRecord) -> bool:
        return e.event_type == "login" and e.status in ("failure", "denied")

    @staticmethod
    def is_access_denied(e: EventRecord) -> bool:
        return e.event_type != "login" and e.status in ("denied", "failure")

    def _push(self, name: str, entity: str | None, e: EventRecord, i: int):
        if entity is not None:
            times, ids = self._index[(name, entity)]
            times.append(e.timestamp)
            ids.append(i)

    def window(self, name: str, entity: str | None, centre, before: float, after: float = 0) -> list[int]:
        """Indices of events in series `name` for `entity` from `before` minutes earlier to `after` later."""
        if entity is None or (name, entity) not in self._index:
            return []
        times, ids = self._index[(name, entity)]
        return ids[bisect_left(times, centre - timedelta(minutes=before)):
                   bisect_right(times, centre + timedelta(minutes=after))]

    def _build(self) -> list[EventContext]:
        cfg = self.config
        keywords = [k.lower() for k in cfg.sensitive_keywords if k.strip()]
        learning, novelty = timedelta(hours=cfg.learning_hours), timedelta(hours=cfg.novelty_hours)
        first_user, first_seen, prior = {}, {}, defaultdict(int)
        ip_users, ip_days = defaultdict(set), defaultdict(set)
        for e in self.events:
            if e.source_ip and e.username:
                ip_users[e.source_ip].add(e.username)
                ip_days[e.source_ip].add(e.timestamp.date())
        host_users, host_ips = defaultdict(set), defaultdict(set)
        for e in self.events:
            if e.host:
                host_users[e.host].add(e.username)
                host_ips[e.host].add(e.source_ip)
        servers = {h for h in host_users if len(host_users[h]) >= 5 and len(host_ips[h]) >= 3}
        shared = {ip for ip in ip_users if len(ip_users[ip]) >= 3 and len(ip_days[ip]) >= 3}

        out = []
        for i, e in enumerate(self.events):
            u, t = e.username, e.timestamp
            first_user.setdefault(u, t)

            def is_new(kind: str, value: str | None) -> bool:
                if u is None or value is None:
                    return False
                first = first_seen.setdefault((kind, u, value), t)
                return first - first_user[u] >= learning and t - first < novelty

            hour = t.hour + t.minute / 60
            out.append(EventContext(
                after_hours=not cfg.business_start <= hour < cfg.business_end,
                weekend=t.weekday() >= 5,
                sensitive=bool(e.resource) and any(k in e.resource.lower() for k in keywords),
                history_ok=u is not None and t - first_user[u] >= learning,
                ip_new=is_new("ip", e.source_ip), host_new=is_new("host", e.host),
                resource_new=is_new("resource", e.resource), user_prior=prior[u], shared_ip=e.source_ip in shared,
                shared_host=e.host in servers))
            prior[u] += 1
            self._push("user", u, e, i)
            self._push("ip", e.source_ip, e, i)
            if self.is_login_failure(e):
                self._push("user_fail", u, e, i)
                self._push("ip_fail", e.source_ip, e, i)
            elif self.is_access_denied(e):
                self._push("user_denied", u, e, i)
            if out[-1].sensitive:
                self._push("user_sensitive", u, e, i)
        return out
