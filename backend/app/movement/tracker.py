"""Clues about how accounts move between computers, computed login by login.

Attackers with stolen passwords log in successfully, so there is nothing wrong with a single login. What gives them away is
movement: an account on a computer it never used, reaching targets it never reached, several accounts appearing on one computer.

Every clue looks only at the past, so the same code works on a stored file and on a live stream. Names of users and computers
are never clues themselves: a model that saw them could simply memorise the attacker's computer.
"""
from __future__ import annotations

from collections import defaultdict, deque
from math import log1p

FEATURES = {
    "failed": "the login failed",
    "ntlm": "older login method (NTLM)",
    "method_new": "login method is new for this account",
    "account_days": "days this account has been seen",
    "source_days": "days this source computer has been seen",
    "source_new": "account never used this source computer before",
    "source_recent": "account first used this source computer in the last 24 h",
    "target_new": "account never logged in to this target before",
    "route_new": "nobody went from this source to this target before",
    "account_sources": "source computers this account used before",
    "account_targets": "targets this account reached before",
    "source_accounts": "accounts seen on this source computer before",
    "target_accounts": "accounts that reached this target before",
    "new_accounts_on_source_24h": "accounts that are new on this source computer within 24 h",
    "new_routes_from_source_24h": "new targets from this source computer within 24 h",
    "new_targets_1h": "new targets for this account within 1 h",
    "new_targets_24h": "new targets for this account within 24 h",
    "new_sources_24h": "new source computers for this account within 24 h",
    "new_target_ratio": "new targets compared with this account's usual pace",
    "new_route_ratio": "new targets compared with this source computer's usual pace",
    "account_failures_1h": "failed logins of this account within 1 h",
    "source_failures_1h": "failed logins from this source computer within 1 h",
}
NAMES = list(FEATURES)
# What the first version of Evidentia could see in such a log. Used to measure what the new clues add.
OLD_CLUES = ["failed", "source_new", "source_recent", "target_new", "account_days", "account_failures_1h", "source_failures_1h"]
HOUR, DAY = 3600, 86400


def _recent(events: deque, now: int, span: int) -> int:
    while events and now - events[0] >= span:
        events.popleft()
    return len(events)


class MovementTracker:
    """Feed logins in time order. `update` returns the clues for one login and then remembers it."""

    def __init__(self) -> None:
        self._ids: dict[str, int] = {}
        self.account_first: dict[int, int] = {}
        self.source_first: dict[int, int] = {}
        self.pair_first: dict[tuple[int, int], int] = {}  # (source, account) -> first seen
        self.reached: set[tuple[int, int]] = set()  # (account, target)
        self.routes: set[tuple[int, int]] = set()  # (source, target)
        self.methods: set[tuple[int, str]] = set()
        self.account_sources = defaultdict(int)
        self.account_targets = defaultdict(int)
        self.source_accounts = defaultdict(int)
        self.source_targets = defaultdict(int)
        self.target_accounts = defaultdict(int)
        self.new_on_source = defaultdict(deque)
        self.new_routes = defaultdict(deque)
        self.new_targets_hour = defaultdict(deque)
        self.new_targets_day = defaultdict(deque)
        self.new_sources = defaultdict(deque)
        self.account_failures = defaultdict(deque)
        self.source_failures = defaultdict(deque)

    def id(self, name: str) -> int:
        return self._ids.setdefault(name, len(self._ids))

    def update(self, time: int, account: str, source: str, target: str, method: str, ok: bool) -> list[float]:
        a, s, t = self.id("u" + account), self.id("c" + source), self.id("c" + target)
        account_days = (time - self.account_first.setdefault(a, time)) / DAY
        source_days = (time - self.source_first.setdefault(s, time)) / DAY
        source_new, target_new, route_new = (s, a) not in self.pair_first, (a, t) not in self.reached, (s, t) not in self.routes
        method_new = (a, method) not in self.methods
        first_here = self.pair_first.setdefault((s, a), time)
        before = (self.account_sources[a], self.account_targets[a], self.source_accounts[s], self.target_accounts[t])
        usual_account, usual_source = self.account_targets[a] / max(account_days, 1), self.source_targets[s] / max(source_days, 1)
        if source_new:
            self.account_sources[a] += 1
            self.source_accounts[s] += 1
            self.new_on_source[s].append(time)
            self.new_sources[a].append(time)
        if target_new:
            self.reached.add((a, t))
            self.account_targets[a] += 1
            self.target_accounts[t] += 1
            self.new_targets_hour[a].append(time)
            self.new_targets_day[a].append(time)
        if route_new:
            self.routes.add((s, t))
            self.source_targets[s] += 1
            self.new_routes[s].append(time)
        if method_new:
            self.methods.add((a, method))
        if not ok:
            self.account_failures[a].append(time)
            self.source_failures[s].append(time)
        targets_day, routes_day = _recent(self.new_targets_day[a], time, DAY), _recent(self.new_routes[s], time, DAY)
        # Counts are capped before taking logs, so that a network of 500 and one of 15,000 people look alike to the model.
        capped = [log1p(min(n, 50)) for n in before]
        return [not ok, method.upper().startswith(("NTLM", "MICROSOFT_AUTH")), method_new, min(account_days, 10), min(source_days, 10),
                source_new, time - first_here < DAY, target_new, route_new, *capped,
                log1p(_recent(self.new_on_source[s], time, DAY)), log1p(routes_day), log1p(_recent(self.new_targets_hour[a], time, HOUR)), log1p(targets_day),
                log1p(_recent(self.new_sources[a], time, DAY)), log1p(targets_day / (1 + usual_account)), log1p(routes_day / (1 + usual_source)),
                log1p(_recent(self.account_failures[a], time, HOUR)), log1p(_recent(self.source_failures[s], time, HOUR))]
