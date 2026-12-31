import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.ingestion.csv_parser import ParseError
from app.ingestion.syslog_parser import parse_login_log
from tests.conftest import API

SAMPLES = Path(__file__).resolve().parents[2] / "samples"
NOW = datetime(2026, 12, 30, tzinfo=timezone.utc)


def upload(client, *files):
    return client.post(f"{API}/cases", files=[("files", f if isinstance(f, tuple) else (f, (SAMPLES / f).read_bytes())) for f in files])


def report(client, *files):
    r = upload(client, *files)
    assert r.status_code == 201, r.text
    return client.get(f"{API}/cases/{r.json()['id']}").json()


def test_ssh_and_sudo_lines():
    log = """Dec 29 10:00:00 web01 sshd[1]: Failed password for invalid user admin from 203.0.113.5 port 1 ssh2
Dec 29 10:00:01 web01 sshd[1]: message repeated 3 times: [ Failed password for root from 2001:db8::5 port 1 ssh2]
2026-12-29T10:00:02.123456+05:30 web01 sshd-session[9]: Accepted publickey for asha from 192.0.2.1 port 1 ssh2: ED25519 x
Jan  5 10:00:03 web01 sudo:   asha : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls
Dec 29 10:00:04 web01 sudo:   dev : command not allowed ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh
Dec 29 10:00:05 web01 CRON[3]: session opened
not a log line"""
    rows = parse_login_log(log, 100, NOW)
    assert [(r["username"], r["event_type"], r["status"]) for r in rows] == [("admin", "login", "failure")] + [("root", "login", "failure")] * 3 + [
        ("asha", "login", "success"), ("asha", "file_access", "success"), ("dev", "file_access", "denied")]
    assert len({r["event_id"] for r in rows}) == len(rows)
    assert rows[0]["timestamp"].startswith("2026-12-29") and rows[5]["timestamp"].startswith("2026-01-05")
    assert parse_login_log("Dec 31 23:00:00 h sshd[1]: Accepted password for a from 192.0.2.1 port 1 ssh2", 9, datetime(2027, 1, 2, tzinfo=timezone.utc))[0]["timestamp"].startswith("2026")


def test_other_text_files_are_explained():
    with pytest.raises(ParseError, match="No SSH logins"):
        parse_login_log("hello\nworld", 10)


def test_linux_log_report_points_to_the_original_lines(client):
    r = report(client, "linux_auth.log")
    lines = (SAMPLES / "linux_auth.log").read_text().splitlines()
    titles = " ".join(i["title"] for i in r["incidents"])
    assert "Successful login after repeated failures: dev" in titles and "One address trying many accounts" in titles
    for i in r["incidents"]:
        assert {x for f in i["facts"] for x in f["events"]} <= {e["event_id"] for e in i["evidence"]}
        for e in i["evidence"]:
            assert lines[e["row"] - 1] == e["original"]["line"]


def test_mixed_files_make_one_report(client):
    r = report(client, "linux_auth.log", "auth_events_messy.csv", "cic_ids2017_format.csv", ("notes.txt", b"hello"), ("photo.png", b"x"))
    assert {f["name"]: f["used"] for f in r["files"]} == {"linux_auth.log": True, "auth_events_messy.csv": True, "cic_ids2017_format.csv": True, "notes.txt": False, "photo.png": False}
    assert {e["file"] for i in r["incidents"] for e in i["evidence"]} == {"linux_auth.log", "auth_events_messy.csv"}
    csv_rows = (SAMPLES / "auth_events_messy.csv").read_text().splitlines()
    e = next(e for i in r["incidents"] for e in i["evidence"] if e["file"].endswith(".csv"))
    assert e["original"]["Time"] in csv_rows[e["row"]]
    assert r["traffic"][0]["format"] == "CIC-IDS2017"


def test_same_file_twice_is_counted_once(client):
    content = (SAMPLES / "linux_auth.log").read_bytes()
    once, twice = report(client, "linux_auth.log"), report(client, "linux_auth.log", ("linux_auth.log", content))
    assert once["events"] == twice["events"] and once["incident_total"] == twice["incident_total"]


def test_quiet_log_and_labels(client):
    rows = [{"timestamp": f"2026-03-0{d}T10:00:00Z", "username": "a", "source_ip": "192.0.2.1", "event_type": "login", "status": "success", "host": "W", "label": "malicious"} for d in range(2, 7)]
    r = report(client, ("a.json", json.dumps(rows).encode()))
    assert r["summary"] == "Nothing suspicious was found in these logs." and "malicious" not in json.dumps(r)


def test_nothing_usable(client):
    r = upload(client, ("a.png", b"x"), ("b.csv", b"x,y\n1,2"))
    assert r.status_code == 422 and "a.png" in r.json()["detail"] and "Missing required" in r.json()["detail"]


def test_sample_downloads_and_delete(client):
    i = client.post(f"{API}/cases/sample").json()["id"]
    assert client.get(f"{API}/cases/{i}/download").content.startswith(b"%PDF")
    data = client.get(f"{API}/cases/{i}/download", params={"format": "json"}).json()
    assert data["synthetic"] and "scenario" not in json.dumps(data) and sum(data["severities"].values()) == data["incident_total"]
    assert client.delete(f"{API}/cases/{i}").status_code == 204 and client.get(f"{API}/cases/{i}").status_code == 404


def test_login_from_elsewhere_is_not_called_a_guessed_password(client):
    rows = [f"2026-03-02T10:00:0{n}Z,ana,203.0.113.5,login,failure" for n in range(8)] + ["2026-03-02T10:01:00Z,ana,192.0.2.1,login,success"]
    r = report(client, ("a.csv", ("time,user,ip,action,result\n" + "\n".join(rows)).encode()))
    assert r["incidents"] and not any("Successful login after" in i["title"] for i in r["incidents"])
