"""Result objects returned by both engines, so storage, UI and evaluation treat them the same way."""
from __future__ import annotations

from dataclasses import dataclass, field


def plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}{'es' if word.endswith('ss') else 's'}"


@dataclass
class AlertResult:
    event_key: int
    rule: str
    severity: str
    explanation: str
    confidence: float | None = None
    details: dict = field(default_factory=dict)


@dataclass
class LinkResult:
    source_key: int
    target_key: int
    score: float
    factors: dict[str, float]
    explanation: str


@dataclass
class GroupResult:
    """One incident, or a group the engine looked at and decided not to escalate (suppressed)."""
    event_keys: list[int]
    severity: str
    reasons: list[str]
    links: list[LinkResult] = field(default_factory=list)
    context_keys: list[int] = field(default_factory=list)
    scores: dict[int, float] = field(default_factory=dict)
    confidence: float | None = None
    suppressed: bool = False
    rules: dict[str, int] = field(default_factory=dict)


@dataclass
class EngineResult:
    engine: str
    alerts: list[AlertResult]
    groups: list[GroupResult]
    stage_ms: dict[str, float]
    model_info: dict | None = None

    @property
    def incidents(self) -> list[GroupResult]:
        return [g for g in self.groups if not g.suppressed]
