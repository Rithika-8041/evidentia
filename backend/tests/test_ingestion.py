import json

import pytest

from app.ingestion.csv_parser import ParseError, parse_csv
from app.ingestion.json_parser import parse_json
from app.normalisation.event_schema import SchemaError, normalise_rows
from tests.conftest import API

ROW = {"timestamp": "2026-03-02T09:00:00Z", "username": "Ana", "source_ip": "192.0.2.1", "event_type": "Logon", "status": "FAILED"}


def one(**changes):
    rows, quality = normalise_rows([{**ROW, **changes}, {**ROW, "username": "other"}])
    return rows[0], quality


def test_normalises_aliases_and_keeps_the_original():
    row, _ = one()
    assert (row.event["username"], row.event["event_type"], row.event["status"]) == ("ana", "login", "failure")
    assert row.raw["event_type"] == "Logon" and row.raw["username"] == "Ana"


@pytest.mark.parametrize("value,expected", [("2026-03-02T09:00:00+05:30", 3), ("2026-03-02 09:00:00", 9), ("1772442000", 9), ("1772442000000", 9)])
def test_timestamps_become_utc(value, expected):
    assert one(timestamp=value)[0].event["timestamp"].hour == expected


def test_bad_values_are_rejected_or_noted():
    assert "unreadable timestamp" in one(timestamp="soon")[0].reason
    assert "missing required value" in one(status="")[0].reason
    row, _ = one(source_ip="999.1.1.1")
    assert row.event["source_ip"] is None and "not a valid IP" in " ".join(row.notes)
    assert one(username="", source_ip="nope")[0].outcome == "rejected"


def test_duplicates_and_reused_ids():
    a = {**ROW, "event_id": "X1"}
    rows, _ = normalise_rows([a, dict(a), {**a, "username": "bob"}])
    assert [r.outcome for r in rows] == ["processed", "duplicate", "processed"]
    assert rows[2].event["event_id"] == "X1-R3"


def test_missing_columns_are_named():
    with pytest.raises(SchemaError, match="event_type, status"):
        normalise_rows([{"timestamp": "2026-03-02", "username": "a"}])


def test_labels_leave_the_record():
    row, quality = one(label="malicious", scenario_id="s1", scenario_type="x")
    assert row.truth["label"] == "malicious" and not {"label", "scenario_id", "scenario_type"} & set(row.raw) | set(row.event) & {"label"}
    assert quality["withheld_label_columns"] == ["label", "scenario_id", "scenario_type"]


def test_parsers_explain_problems():
    with pytest.raises(ParseError, match="Line 2 has 3 values"):
        parse_csv("a,b\n1,2,3\n", 10)
    with pytest.raises(ParseError, match="more than 1 rows"):
        parse_csv("a\n1\n2\n", 1)
    with pytest.raises(ParseError, match="not valid JSON"):
        parse_json("{oops", 10)
    assert len(parse_json('{"a":1}\n{"a":2}', 10)) == 2


def upload(client, name, content):
    return client.post(f"{API}/datasets/upload", files={"file": (name, content)})


def test_upload_and_trace_back(client):
    r = upload(client, "../../evil name.json", json.dumps([{**ROW, "extra": "kept"}, {**ROW, "timestamp": "bad"}]))
    assert r.status_code == 201 and r.json()["filename"] == "evil name.json" and r.json()["rejected_count"] == 1
    event = client.get(f"{API}/datasets/{r.json()['id']}/events").json()["items"][0]
    detail = client.get(f"{API}/events/{event['id']}").json()
    assert detail["original"]["content"]["extra"] == "kept" and detail["original"]["row_number"] == 1


@pytest.mark.parametrize("name,content,message", [
    ("a.exe", b"x", "not supported"), ("a.csv", b"", "empty"), ("a.csv", b"PK\x03\x04\0\0", "binary"), ("a.csv", b"a,b\n1,2", "Missing required")])
def test_upload_rejections(client, name, content, message):
    r = upload(client, name, content)
    assert r.status_code == 422 and message in r.json()["detail"]


def test_upload_size_limit(client, settings):
    settings(max_upload_mb=0)
    assert "larger than" in upload(client, "a.csv", b"a,b\n1,2").json()["detail"]


def test_search_is_literal_not_sql(client, analysed):
    url = f"{API}/datasets/{analysed['dataset']['id']}/events"
    assert client.get(url, params={"search": "' OR 1=1 --"}).json()["total"] == 0
    assert client.get(url, params={"search": "%"}).json()["total"] == 0


def test_times_are_utc_after_a_database_round_trip(client):
    """The server's own time zone must not shift hours, or after-hours detection breaks."""
    d = upload(client, "a.json", json.dumps([ROW])).json()
    assert client.get(f"{API}/datasets/{d['id']}/events").json()["items"][0]["timestamp"] in ("2026-03-02T09:00:00Z", "2026-03-02T09:00:00+00:00")
