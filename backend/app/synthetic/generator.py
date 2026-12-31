"""Synthetic security log generator.

Produces raw records that go through the same ingestion pipeline as an uploaded file. Labels are returned
in separate columns, which ingestion moves to the ground_truth table before any engine can see the data.

Design choices that keep the task honest:
* Event IDs are assigned after sorting by time, so an ID says nothing about its scenario.
* Attackers and legitimate travellers draw source addresses from the same pool.
* Victims keep working normally while they are attacked.
* A new or unrecorded device is not a giveaway: some travellers use one, and some attackers report a known device.
* Attack pacing varies from seconds to many minutes, so fixed windows sometimes miss.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from pydantic import BaseModel, Field

RESERVED_SEED_START = 900_000  # seeds from here on belong to model training, calibration and benchmarks

FIRST = ("Asha Ben Carla Dev Elena Farid Grace Hiro Isla Jonas Kavya Liam Mira Noah Olga Priya Quinn Rosa Sam Tara "
         "Umar Vera Wes Xena Yusuf Zoe Arlo Bela Cyrus Dina").split()
LAST = ("Ashdown Birchall Corwin Dalgaard Esterly Fenwick Garrow Holloway Iverdale Jessup Kestrel Lockridge "
        "Marlowe Northcote Oakhurst Pemberly").split()

DEPARTMENTS = {
    "finance": ["/finance/invoices", "/finance/budget", "/finance/payroll", "/finance/ledger"],
    "hr": ["/hr/policies", "/hr/recruiting", "/hr/employee-records", "/hr/benefits"],
    "engineering": ["/eng/source-repo", "/eng/build-server", "/eng/wiki", "/eng/prod-secrets"],
    "sales": ["/sales/crm", "/sales/quotes", "/sales/customer-db", "/sales/leads"],
    "operations": ["/ops/runbooks", "/ops/monitoring", "/ops/inventory", "/ops/admin-console"],
}
COMMON = ["/shared/intranet", "/shared/handbook", "/shared/calendar", "/shared/templates"]
SENSITIVE = ["/finance/payroll", "/finance/ledger", "/hr/employee-records", "/eng/prod-secrets",
             "/sales/customer-db", "/ops/admin-console"]

MALICIOUS = ["repeated_failed_logins", "failures_then_success", "unfamiliar_ip_login", "login_then_sensitive_access",
             "multi_account_single_ip", "after_hours_access", "repeated_access_denials"]
BENIGN = ["benign_password_mistake", "benign_travel_login", "benign_overtime", "benign_permission_gap", "benign_shared_network",
          "benign_role_change"]
AMBIGUOUS = ["ambiguous_activity"]


class GeneratorParams(BaseModel):
    events: int = Field(2000, ge=200, le=20_000)
    seed: int = Field(42, ge=0, lt=RESERVED_SEED_START)
    days: int = Field(14, ge=5, le=60)
    suspicious_ratio: float = Field(0.12, ge=0, le=0.4)
    benign_anomaly_ratio: float = Field(0.06, ge=0, le=0.3)
    ambiguous_ratio: float = Field(0.03, ge=0, le=0.2)
    missing_host_ratio: float = Field(0.03, ge=0, le=0.3)
    scenarios: list[str] = Field(default_factory=lambda: MALICIOUS + BENIGN + AMBIGUOUS)


@dataclass
class Employee:
    username: str
    department: str
    host: str
    office_ip: str
    home_ip: str
    start_hour: float
    remote_share: float
    cleared: bool  # legitimately uses the department's sensitive resource


class Generator:
    def __init__(self, params: GeneratorParams, seed: int | None = None):
        self.p = params
        self.r = random.Random(params.seed if seed is None else seed)
        self.start = datetime(2026, 3, 2, tzinfo=timezone.utc)  # a Monday
        self.rows: list[dict] = []
        self.counter = 0
        count = max(12, min(80, params.events // 60))
        names = [(f, l) for f in FIRST for l in LAST]
        self.r.shuffle(names)
        homes = [f"198.51.100.{i}" for i in range(1, 255)]
        self.r.shuffle(homes)
        self.staff = [Employee(f"{f}.{l}".lower(), self.r.choice(list(DEPARTMENTS)), f"WS-{100 + i}",
                               f"192.0.2.{10 + i % 4}", homes[i], self.r.gauss(8.7, 0.7), self.r.choice([0.1, 0.2, 0.5]),
                               self.r.random() < 0.4)
                      for i, (f, l) in enumerate(names[:count])]
        self.external = homes[count:] + [f"203.0.113.{i}" for i in range(1, 255)]
        self.r.shuffle(self.external)

    # -- helpers ---------------------------------------------------------------------------------------------
    def external_ip(self) -> str:
        return self.external[self.counter % len(self.external)]

    def moment(self, first_hour: float, last_hour: float, weekday: bool = True) -> datetime:
        """A random time inside the log. Anomalies start on day 2, once some history exists."""
        while True:
            day = self.start + timedelta(days=self.r.randrange(1, self.p.days))
            if not weekday or day.weekday() < 5:
                return day + timedelta(hours=self.r.uniform(first_hour, last_hour))

    def pace(self) -> float:
        """Seconds between automated attempts. One pace per attack: scripted, human or deliberately slow."""
        return self.r.choices([self.r.uniform(1, 8), self.r.uniform(15, 60), self.r.uniform(120, 420)], [5, 4, 2])[0]

    def add(self, when, user, ip, host, kind, resource, status, truth):
        self.rows.append(dict(timestamp=when, username=user, source_ip=ip, destination_ip="192.0.2.200",
                              event_type=kind, resource=resource, status=status, host=host,
                              label=truth[0], scenario_type=truth[1], scenario_id=truth[2]))

    def truth(self, label: str, scenario: str) -> tuple[str, str, str]:
        self.counter += 1
        return label, scenario, f"{scenario}-{self.counter:04d}"

    def step(self, when: datetime, low: float, high: float) -> datetime:
        return when + timedelta(seconds=self.r.uniform(low, high))

    def unknown_host(self) -> str | None:
        return self.r.choice([f"DEV-{self.r.randrange(1000, 9999)}", None])

    def attacker_host(self, e: Employee) -> str | None:
        """Device names are reported by the client, so an attacker can present the victim's own."""
        return e.host if self.r.random() < 0.3 else self.unknown_host()

    def resources(self, e: Employee) -> list[str]:
        own = [x for x in DEPARTMENTS[e.department] if e.cleared or x not in SENSITIVE]
        return own * 2 + COMMON

    # -- normal activity -------------------------------------------------------------------------------------
    def normal_session(self):
        r, e = self.r, self.r.choice(self.staff)
        day = self.start + timedelta(days=r.randrange(self.p.days))
        if day.weekday() >= 5 and r.random() < 0.93:
            day -= timedelta(days=2)
        t = day + timedelta(hours=min(max(r.gauss(e.start_hour, 0.6) + r.choice([0, 0, 4, 5.5]), 5.5), 17.5))
        ip = e.home_ip if r.random() < e.remote_share else e.office_ip
        truth = ("normal", "normal_employee_login", None)
        self.add(t, e.username, ip, e.host, "login", "/auth/sso", "success", truth)
        for _ in range(r.randrange(2, 7)):
            t = self.step(t, 60, 2400)
            self.add(t, e.username, ip, e.host, r.choices(["file_access", "file_download", "file_modify"], [7, 1, 2])[0],
                     r.choice(self.resources(e)), "denied" if r.random() < 0.012 else "success", truth)
        if r.random() < 0.6:
            self.add(self.step(t, 60, 1800), e.username, ip, e.host, "logout", "/auth/sso", "success", truth)

    # -- malicious scenarios ---------------------------------------------------------------------------------
    def repeated_failed_logins(self):
        e, ip, t, pace = self.r.choice(self.staff), self.external_ip(), self.moment(0, 24, False), self.pace()
        host = self.attacker_host(e)
        truth = self.truth("malicious", "repeated_failed_logins")
        for _ in range(self.r.randrange(6, 22)):
            self.add(t, e.username, ip, host, "login", "/auth/sso", "failure", truth)
            t = self.step(t, pace * 0.6, pace * 1.4)

    def _post_access(self, t, user, ip, host, truth, low, high, sensitive_share):
        for _ in range(self.r.randrange(low, high)):
            t = self.step(t, 20, 700)
            pool = SENSITIVE if self.r.random() < sensitive_share else sum(DEPARTMENTS.values(), []) + COMMON
            self.add(t, user, ip, host, self.r.choice(["file_access", "file_access", "file_download"]), self.r.choice(pool),
                     "denied" if self.r.random() < 0.15 else "success", truth)

    def failures_then_success(self):
        e, ip, t, pace = self.r.choice(self.staff), self.external_ip(), self.moment(0, 24, False), self.pace()
        host = self.attacker_host(e)
        truth = self.truth("malicious", "failures_then_success")
        for _ in range(self.r.randrange(4, 13)):
            self.add(t, e.username, ip, host, "login", "/auth/sso", "failure", truth)
            t = self.step(t, pace * 0.6, pace * 1.4)
        self.add(t, e.username, ip, host, "login", "/auth/sso", "success", truth)
        self._post_access(t, e.username, ip, host, truth, 1, 5, 0.4)

    def unfamiliar_ip_login(self):
        e, ip, t = self.r.choice(self.staff), self.external_ip(), self.moment(6, 23, False)
        host = self.attacker_host(e)
        truth = self.truth("malicious", "unfamiliar_ip_login")
        self.add(t, e.username, ip, host, "login", "/auth/sso", "success", truth)
        self._post_access(t, e.username, ip, host, truth, 2, 5, 0.15)

    def login_then_sensitive_access(self):
        e, ip, t = self.r.choice(self.staff), self.external_ip(), self.moment(0, 24, False)
        host = self.attacker_host(e)
        truth = self.truth("malicious", "login_then_sensitive_access")
        self.add(t, e.username, ip, host, "login", "/auth/sso", "success", truth)
        self._post_access(t, e.username, ip, host, truth, 3, 8, 0.85)

    def multi_account_single_ip(self):
        ip, host, t, pace = self.external_ip(), self.unknown_host(), self.moment(0, 24, False), self.pace()
        truth = self.truth("malicious", "multi_account_single_ip")
        for e in self.r.sample(self.staff, self.r.randrange(4, 9)):
            for _ in range(self.r.randrange(1, 4)):
                self.add(t, e.username, ip, host, "login", "/auth/sso", "failure", truth)
                t = self.step(t, pace * 0.6, pace * 1.4)
            if self.r.random() < 0.2:
                self.add(t, e.username, ip, host, "login", "/auth/sso", "success", truth)
                self._post_access(t, e.username, ip, host, truth, 1, 3, 0.4)
                t = self.step(t, pace * 0.6, pace * 1.4)

    def after_hours_access(self):
        # An insider or a stolen workstation session: known host and address, wrong hours, unusual sensitive files.
        e = self.r.choice(self.staff)
        t = self.moment(22, 28)
        truth = self.truth("malicious", "after_hours_access")
        ip = self.r.choice([e.office_ip, e.home_ip])
        self.add(t, e.username, ip, e.host, "login", "/auth/sso", "success", truth)
        self._post_access(t, e.username, ip, e.host, truth, 3, 8, 0.75)

    def repeated_access_denials(self):
        e, t, pace = self.r.choice(self.staff), self.moment(7, 23), self.pace()
        truth = self.truth("malicious", "repeated_access_denials")
        pool = SENSITIVE + [x for d, items in DEPARTMENTS.items() if d != e.department for x in items]
        ip = self.r.choice([e.office_ip, e.home_ip, self.external_ip()])
        for resource in self.r.sample(pool, self.r.randrange(5, 12)):
            self.add(t, e.username, ip, e.host, "file_access", resource, "denied", truth)
            t = self.step(t, pace * 0.6, pace * 1.4)

    # -- benign anomalies ------------------------------------------------------------------------------------
    def benign_password_mistake(self):
        e, t = self.r.choice(self.staff), self.moment(6.5, 18)
        truth, ip = self.truth("benign_anomaly", "benign_password_mistake"), self.r.choice([e.office_ip, e.home_ip])
        for _ in range(self.r.choices([1, 2, 3, 4, 5], [4, 5, 4, 2, 1])[0]):
            self.add(t, e.username, ip, e.host, "login", "/auth/sso", "failure", truth)
            t = self.step(t, 5, 60)
        self.add(t, e.username, ip, e.host, "login", "/auth/sso", "success", truth)
        self._routine(t, e, ip, truth, 1, 4)

    def _routine(self, t, e, ip, truth, low, high, host="own", extra=()):
        for _ in range(self.r.randrange(low, high)):
            t = self.step(t, 60, 1500)
            self.add(t, e.username, ip, e.host if host == "own" else host, self.r.choice(["file_access", "file_access", "file_download"]),
                     self.r.choice(self.resources(e) + list(extra)), "success", truth)

    def benign_travel_login(self):
        e, t, ip = self.r.choice(self.staff), self.moment(6, 22, False), self.external_ip()
        host = self.unknown_host() if self.r.random() < 0.35 else e.host  # hotel PC or personal phone
        truth = self.truth("benign_anomaly", "benign_travel_login")
        for _ in range(self.r.choice([0, 0, 1, 3])):
            self.add(t, e.username, ip, host, "login", "/auth/sso", "failure", truth)
            t = self.step(t, 8, 60)
        self.add(t, e.username, ip, host, "login", "/auth/sso", "success", truth)
        self._routine(t, e, ip, truth, 2, 5, host)

    def benign_overtime(self):
        e, t = self.r.choice(self.staff), self.moment(19.5, 25)
        truth, ip = self.truth("benign_anomaly", "benign_overtime"), self.r.choice([e.office_ip, e.home_ip])
        self.add(t, e.username, ip, e.host, "login", "/auth/sso", "success", truth)
        month_end = [x for x in DEPARTMENTS[e.department] if x in SENSITIVE] * 3 if self.r.random() < 0.4 else []
        self._routine(t, e, ip, truth, 2, 7, extra=month_end)

    def benign_permission_gap(self):
        # Retrying one folder after a permission change, or a new team member finding out what is not set up yet.
        e, t = self.r.choice(self.staff), self.moment(8, 17)
        truth, ip = self.truth("benign_anomaly", "benign_permission_gap"), self.r.choice([e.office_ip, e.home_ip])
        own = DEPARTMENTS[e.department]
        pool = own + COMMON if self.r.random() < 0.4 else [self.r.choice(own)]
        for _ in range(self.r.randrange(2, 8)):
            self.add(t, e.username, ip, e.host, "file_access", self.r.choice(pool), "denied", truth)
            t = self.step(t, 10, 240)

    def benign_shared_network(self):
        # Several colleagues at a conference behind one unfamiliar address, some of them mistyping.
        ip, t = self.external_ip(), self.moment(8, 20)
        truth = self.truth("benign_anomaly", "benign_shared_network")
        for e in self.r.sample(self.staff, self.r.randrange(3, 6)):
            if self.r.random() < 0.5:
                self.add(t, e.username, ip, e.host, "login", "/auth/sso", "failure", truth)
                t = self.step(t, 8, 60)
            self.add(t, e.username, ip, e.host, "login", "/auth/sso", "success", truth)
            self._routine(t, e, ip, truth, 1, 3)
            t = self.step(t, 60, 900)

    def benign_role_change(self):
        # A newly cleared employee opens sensitive files for the first time during office hours.
        e, t = self.r.choice(self.staff), self.moment(8, 16.5)
        truth, ip = self.truth("benign_anomaly", "benign_role_change"), self.r.choice([e.office_ip, e.home_ip])
        self.add(t, e.username, ip, e.host, "login", "/auth/sso", "success", truth)
        for resource in self.r.sample(SENSITIVE, self.r.randrange(1, 4)):
            t = self.step(t, 60, 900)
            self.add(t, e.username, ip, e.host, "file_access", resource, "success", truth)

    # -- ambiguous -------------------------------------------------------------------------------------------
    def ambiguous_activity(self):
        # Evidence genuinely points both ways, so these are excluded from right/wrong scoring and reported apart.
        e, t = self.r.choice(self.staff), self.moment(17, 24)
        truth, ip = self.truth("ambiguous", "ambiguous_activity"), self.external_ip()
        host = self.r.choice([e.host, None, self.unknown_host()])
        for _ in range(self.r.randrange(0, 4)):
            self.add(t, e.username, ip, host, "login", "/auth/sso", "failure", truth)
            t = self.step(t, 10, 90)
        self.add(t, e.username, ip, host, "login", "/auth/sso", "success", truth)
        for resource in [self.r.choice(self.resources(e)), self.r.choice(SENSITIVE)][: self.r.randrange(1, 3)]:
            t = self.step(t, 60, 900)
            self.add(t, e.username, ip, host, "file_access", resource, "success", truth)

    # -- assembly --------------------------------------------------------------------------------------------
    def run(self) -> list[dict]:
        unknown = set(self.p.scenarios) - set(MALICIOUS + BENIGN + AMBIGUOUS)
        if unknown:
            raise ValueError(f"Unknown scenario(s): {', '.join(sorted(unknown))}")
        for group, ratio in ((MALICIOUS, self.p.suspicious_ratio), (BENIGN, self.p.benign_anomaly_ratio),
                             (AMBIGUOUS, self.p.ambiguous_ratio)):
            chosen = [s for s in group if s in self.p.scenarios]
            target, before, i = int(self.p.events * ratio), len(self.rows), 0
            self.r.shuffle(chosen)
            while chosen and len(self.rows) - before < target:  # cycle, so every chosen type appears early
                getattr(self, chosen[i % len(chosen)])()
                i += 1
        special = len(self.rows)
        while len(self.rows) < self.p.events:
            self.normal_session()
        # Trim only normal rows so the requested size is exact and scenarios stay intact.
        self.rows = self.rows[: max(self.p.events, special)]
        self.rows.sort(key=lambda x: x["timestamp"])
        for i, row in enumerate(self.rows, start=1):
            if row["host"] and self.r.random() < self.p.missing_host_ratio:
                row["host"] = None
            row["timestamp"] = row["timestamp"].strftime("%Y-%m-%dT%H:%M:%SZ")
        return [{"event_id": f"EVT-{i:05d}", **row} for i, row in enumerate(self.rows, start=1)]


def generate(params: GeneratorParams, seed: int | None = None) -> list[dict]:
    return Generator(params, seed).run()
