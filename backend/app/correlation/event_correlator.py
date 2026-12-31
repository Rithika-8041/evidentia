"""Multi-factor event correlation.

Two events are linked only when their relationship score reaches the threshold AND they share at least one
entity (account, address or device). Closeness in time adds to a score but can never create a link alone.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from pydantic import BaseModel, Field

from app.detection.context import Timeline
from app.detection.results import LinkResult


class CorrelationConfig(BaseModel):
    same_account: float = Field(0.30, ge=0, le=1)
    same_ip: float = Field(0.35, ge=0, le=1)
    same_host: float = Field(0.15, ge=0, le=1)
    time_proximity: float = Field(0.20, ge=0, le=1)
    related_resource: float = Field(0.10, ge=0, le=1)
    event_relationship: float = Field(0.15, ge=0, le=1)
    different_origin_penalty: float = Field(0.25, ge=0, le=1)
    shared_ip_discount: float = Field(0.2, ge=0, le=1)  # an office gateway links almost everyone to everyone
    max_gap_min: float = Field(90, ge=1, le=1440)
    link_threshold: float = Field(0.6, ge=0.05, le=1.5)


# (earlier, later) -> why that order is meaningful
def _relationship(a, b) -> str | None:
    la, lb = a.event_type == "login", b.event_type == "login"
    fail_a, fail_b = a.status in ("failure", "denied"), b.status in ("failure", "denied")
    if la and lb and fail_a and fail_b:
        return "consecutive failed logins"
    if la and lb and fail_a and not fail_b:
        return "failed login followed by a successful login"
    if la and not lb and not fail_a:
        return "login followed by resource access"
    if not la and not lb and fail_a and fail_b:
        return "repeated access denials"
    if not la and not lb and a.event_type != "logout" and b.event_type != "logout":
        return "continued resource access"
    return None


def score_pair(timeline: Timeline, i: int, j: int, cfg: CorrelationConfig) -> tuple[float, dict[str, float], str] | None:
    """Score events i (earlier) and j (later). Returns None when they share no entity."""
    a, b = timeline.events[i], timeline.events[j]
    minutes = (b.timestamp - a.timestamp).total_seconds() / 60
    factors: dict[str, float] = {}
    text: list[str] = []
    user = a.username is not None and a.username == b.username
    ip = a.source_ip is not None and a.source_ip == b.source_ip
    host = a.host is not None and a.host == b.host and timeline.origin_noun == "address"  # otherwise already counted as origin
    if user:
        factors["same_account"] = cfg.same_account
        text.append(f"same account ({a.username})")
    if ip:
        shared = timeline.context[i].shared_ip
        factors["same_ip"] = cfg.same_ip * (cfg.shared_ip_discount if shared else 1)
        text.append(f"same {timeline.origin_noun} ({a.source_ip}{', a shared gateway, so weak evidence' if shared else ''})")
    if host:
        server = timeline.context[i].shared_host
        factors["same_host"] = cfg.same_host * (cfg.shared_ip_discount if server else 1)
        text.append(f"same {'server' if server else 'device'} ({a.host}{', used by many, so weak evidence' if server else ''})")
    if not factors:
        return None
    factors["time_proximity"] = cfg.time_proximity * max(0.0, 1 - minutes / cfg.max_gap_min)
    text.append(f"{minutes:.1f} min apart")
    if a.resource and b.resource and a.event_type != "login" and b.event_type != "login":
        if a.resource == b.resource:
            factors["related_resource"] = cfg.related_resource
            text.append(f"same resource ({a.resource})")
        elif timeline.context[i].sensitive and timeline.context[j].sensitive:
            factors["related_resource"] = cfg.related_resource
            text.append("both resources are sensitive")
        elif a.resource.strip("/").split("/")[0] == b.resource.strip("/").split("/")[0]:
            factors["related_resource"] = cfg.related_resource / 2
            text.append("same resource area")
    relation = _relationship(a, b)
    if relation and (user or ip):
        factors["event_relationship"] = cfg.event_relationship
        text.append(relation)
    if user and a.source_ip and b.source_ip and not ip and (not host or timeline.context[i].shared_host):
        # Same name from two places: quite possibly the real owner working while someone else tries the account.
        factors["different_origin"] = -cfg.different_origin_penalty
        text.append(f"but from different origins ({a.source_ip} and {b.source_ip})")
    return sum(factors.values()), factors, "; ".join(text)


def correlate(timeline: Timeline, candidates: list[int], cfg: CorrelationConfig) -> list[tuple[int, int, LinkResult]]:
    """Link candidate events (indices into timeline.events, sorted)."""
    ev, gap = timeline.events, timedelta(minutes=cfg.max_gap_min)
    recent: dict[tuple[str, str], list[int]] = defaultdict(list)
    links = []
    for j in candidates:
        e, partners = ev[j], set()
        for entity in (("u", e.username), ("i", e.source_ip), ("h", e.host)):
            if entity[1] is None:
                continue
            bucket = recent[entity]
            while bucket and e.timestamp - ev[bucket[0]].timestamp > gap:
                bucket.pop(0)
            partners.update(bucket)
            bucket.append(j)
        for i in sorted(partners):
            scored = score_pair(timeline, i, j, cfg)
            if scored and scored[0] >= cfg.link_threshold:
                score, factors, why = scored
                links.append((i, j, LinkResult(ev[i].key, ev[j].key, round(score, 3),
                                               {k: round(v, 3) for k, v in factors.items()}, why)))
    return links


def components(nodes: list[int], edges: list[tuple[int, int]]) -> list[list[int]]:
    """Connected components using union-find."""
    parent = {n: n for n in nodes}

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b in edges:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)
    groups = defaultdict(list)
    for n in nodes:
        groups[find(n)].append(n)
    return [sorted(g) for _, g in sorted(groups.items())]
