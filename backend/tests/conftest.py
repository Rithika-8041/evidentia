"""Tests run against a separate PostgreSQL database, which is wiped at the start."""
import os

TEST_URL = os.environ.get("EVIDENTIA_TEST_DATABASE_URL", "postgresql+psycopg://evidentia:evidentia@localhost:5432/evidentia_test")
assert "test" in TEST_URL.rsplit("/", 1)[1], "refusing to wipe a database whose name does not contain 'test'"
os.environ.update(EVIDENTIA_DATABASE_URL=TEST_URL, EVIDENTIA_AUTH_MODE="disabled", EVIDENTIA_LLM_PROVIDER="none")

from datetime import datetime, timedelta, timezone  # noqa: E402

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.config import get_settings  # noqa: E402
from app.database import models  # noqa: E402,F401
from app.database.session import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.normalisation.event_schema import EventRecord  # noqa: E402

START = datetime(2026, 3, 2, 9, 0, tzinfo=timezone.utc)
API = "/api/v1"


@pytest.fixture(scope="session")
def client():
    Base.metadata.drop_all(engine)
    with TestClient(app) as c:
        yield c


@pytest.fixture
def settings(monkeypatch):
    """Change settings for one test: settings(auth_mode="token")."""
    def change(**values):
        for k, v in values.items():
            monkeypatch.setattr(get_settings(), k, v)
    return change


class Log:
    """Builds small hand-written logs."""

    def __init__(self):
        self.events: list[EventRecord] = []

    def add(self, minutes, user="ana", ip="192.0.2.10", kind="login", status="success", resource=None, host="WS-1"):
        n = len(self.events) + 1
        self.events.append(EventRecord(n, f"EVT-{n:05d}", START + timedelta(minutes=minutes), user, ip, None, kind, resource, status, host))
        return n

    def history(self, user="ana", ip="192.0.2.10", host="WS-1", days=3):
        for d in range(days):
            self.add(d * 1440, user, ip, host=host)
            self.add(d * 1440 + 20, user, ip, "file_access", resource="/shared/wiki", host=host)
        return self


@pytest.fixture
def log():
    return Log()


@pytest.fixture(scope="session")
def analysed(client):
    """A generated dataset with both engines run."""
    dataset = client.post(f"{API}/datasets/generate", json={"events": 1000, "seed": 11}).json()
    runs = {e: client.post(f"{API}/runs", json={"dataset_id": dataset["id"], "engine": e}).json() for e in ("baseline", "evidentia")}
    return {"dataset": dataset, "runs": runs}
