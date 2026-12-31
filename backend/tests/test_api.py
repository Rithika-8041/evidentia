import json
import re

from tests.conftest import API


def first_incident(client, analysed, engine="evidentia"):
    items = client.get(f"{API}/incidents", params={"dataset_id": analysed["dataset"]["id"], "engine": engine}).json()["items"]
    return client.get(f"{API}/incidents/{items[0]['id']}").json()


def test_both_engines_get_identical_input(analysed):
    assert analysed["runs"]["baseline"]["input_hash"] == analysed["runs"]["evidentia"]["input_hash"]


def test_labels_never_reach_investigation_views(client, analysed):
    incident = first_incident(client, analysed)
    event = client.get(f"{API}/events/{incident['events'][0]['id']}").json()
    text = json.dumps([incident, event, client.get(f"{API}/datasets/{analysed['dataset']['id']}/events").json()])
    assert not re.search(r"scenario_id|scenario_type|ground_truth|benign_anomaly|\"label\": \"(malicious|normal|ambiguous)\"", text)


def test_only_evaluation_and_ingestion_touch_ground_truth():
    from pathlib import Path
    app = Path(__file__).resolve().parents[1] / "app"
    users = {p.relative_to(app).as_posix() for p in app.rglob("*.py") if re.search(r"\bGroundTruth\b", p.read_text())}
    assert users == {"database/models.py", "ingestion/upload.py", "evaluation/comparison.py"}


def test_dashboard_adds_up(client, analysed):
    d = client.get(f"{API}/datasets/{analysed['dataset']['id']}/dashboard").json()
    assert d["total_events"] == d["normal_events"] + d["suspicious_events"] == sum(x["events"] for x in d["activity"])
    assert sum(d["alerts_by_severity"].values()) == analysed["runs"]["evidentia"]["alert_count"]
    assert sum(d["incidents_by_severity"].values()) == d["incidents"]


def test_comparison(client, analysed):
    c = client.get(f"{API}/comparison/{analysed['dataset']['id']}").json()
    for name, e in c["engines"].items():
        m = e["metrics"]
        assert m["incidents"]["correct"] + m["incidents"]["partial"] + m["incidents"]["missed"] == m["incidents"]["true_total"] == len(c["attack_cases"])
        assert e["incidents"] == analysed["runs"][name]["incident_count"] == len(e["incident_list"])
        assert sum(m["confusion"].values()) == c["labelled_events"] - m["ambiguous"]["events"]


def test_comparison_without_labels_or_runs(client):
    rows = [{"timestamp": f"2026-03-02T09:0{i}:00Z", "username": "a", "event_type": "login", "status": "failure"} for i in range(9)]
    d = client.post(f"{API}/datasets/upload", files={"file": ("a.json", json.dumps(rows))}).json()
    assert client.get(f"{API}/comparison/{d['id']}").status_code == 409
    for e in ("baseline", "evidentia"):
        assert client.post(f"{API}/runs", json={"dataset_id": d["id"], "engine": e}).status_code == 201
    c = client.get(f"{API}/comparison/{d['id']}").json()
    assert c["engines"]["baseline"]["metrics"] is None and c["engines"]["baseline"]["incidents"] == 1


def test_bad_engine_settings_are_explained(client, analysed):
    r = client.post(f"{API}/runs", json={"dataset_id": analysed["dataset"]["id"], "engine": "baseline", "config": {"group_window_min": -1}})
    assert r.status_code == 422 and "group_window_min" in r.json()["detail"]


def test_status_notes_and_audit(client, analysed):
    i = first_incident(client, analysed)
    assert client.patch(f"{API}/incidents/{i['id']}", json={"status": "investigating"}).json()["status"] == "investigating"
    assert client.patch(f"{API}/incidents/{i['id']}", json={"status": "whatever"}).status_code == 422
    client.post(f"{API}/incidents/{i['id']}/notes", json={"body": "<script>alert(1)</script>"})
    assert client.get(f"{API}/incidents/{i['id']}").json()["notes"][-1]["body"] == "<script>alert(1)</script>"
    assert {"incident.status", "incident.note"} <= {a["action"] for a in client.get(f"{API}/audit").json()}


def test_reports(client, analysed):
    for engine in ("baseline", "evidentia"):
        i = first_incident(client, analysed, engine)
        client.post(f"{API}/incidents/{i['id']}/notes", json={"body": "R&D <b>note</b>"})
        rid = client.post(f"{API}/incidents/{i['id']}/reports").json()["id"]
        assert client.get(f"{API}/reports/{rid}/download").content.startswith(b"%PDF")
        data = client.get(f"{API}/reports/{rid}/download", params={"format": "json"}).json()
        ids = {e["event_id"] for e in i["events"]}
        assert {t["event_id"] for t in data["timeline"]} == {o["event_id"] for o in data["original_records"]} == ids
        assert data["limitations"] and data["next_steps"] and data["facts"] and "scenario" not in json.dumps(data["original_records"])


def test_roles(client, analysed, settings):
    settings(auth_mode="token", auth_tokens="vi:viewer:viewer-token-000001,an:analyst:analyst-token-00001,short:admin:abc")
    who = lambda t: {"Authorization": f"Bearer {t}"}
    viewer, analyst = who("viewer-token-000001"), who("analyst-token-00001")
    d = analysed["dataset"]["id"]
    assert client.get(f"{API}/datasets").status_code == 401
    assert client.get(f"{API}/datasets", headers=who("abc")).status_code == 401, "short tokens are ignored"
    events = client.get(f"{API}/datasets/{d}/events", headers=viewer).json()["items"]
    detail = client.get(f"{API}/events/{events[0]['id']}", headers=viewer).json()
    assert detail["original"] is None and detail["original_restricted"]
    assert client.get(f"{API}/events/{events[0]['id']}", headers=analyst).json()["original"]
    assert client.post(f"{API}/runs", json={"dataset_id": d, "engine": "baseline"}, headers=viewer).status_code == 403
    assert client.delete(f"{API}/datasets/{d}", headers=analyst).status_code == 403
    assert client.get(f"{API}/audit", headers=analyst).status_code == 403


def test_delete_removes_everything(client):
    d = client.post(f"{API}/datasets/generate", json={"events": 300, "seed": 3}).json()["id"]
    client.post(f"{API}/runs", json={"dataset_id": d, "engine": "baseline"})
    assert client.delete(f"{API}/datasets/{d}").status_code == 204
    assert client.get(f"{API}/datasets/{d}").status_code == 404


def test_other_websites_cannot_write(client):
    body = {"events": 300}
    assert client.post(f"{API}/datasets/generate", json=body, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post(f"{API}/datasets/generate", json=body, headers={"Origin": "http://localhost:3000"}).status_code == 201
