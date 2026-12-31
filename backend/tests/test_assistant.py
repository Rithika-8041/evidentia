"""The assistant must stay inside the evidence, with and without a language model."""
import json

import httpx
import pytest

from app.assistant import assistant, providers
from app.investigation.explanation import SUGGESTED
from tests.conftest import API
from tests.test_api import first_incident


@pytest.fixture
def incident(client, analysed):
    return first_incident(client, analysed)


def ask(client, incident, question):
    return client.post(f"{API}/assistant/ask", json={"incident_pk": incident["id"], "question": question}).json()


@pytest.mark.parametrize("question", SUGGESTED + ["How were the events connected?", "Is this account compromised?", "How severe is it?", "Which resources were used?"])
def test_record_based_answers_are_grounded(client, incident, question):
    a = ask(client, incident, question)
    assert a["provider"] == "evidence_rules" and a["fallback_reason"] and a["lead"]
    assert a["facts"] or a["unknowns"]
    assert all(f["events"] for f in a["facts"]), "every fact names its events"
    cited = {x for k in ("facts", "interpretations") for s in a[k] for x in s["events"]}
    assert cited == {c["event_id"] for c in a["citations"]}, "every cited ID resolves to a stored event"


def test_baseline_incidents_work_too(client, analysed):
    for q in SUGGESTED:
        assert ask(client, first_incident(client, analysed, "baseline"), q)["lead"]


def test_unknown_entities_and_off_topic(client, incident):
    a = ask(client, incident, "What about EVT-99999?")
    assert not a["facts"] and "EVT-99999 is not part of this incident" in a["unknowns"][0]
    assert "does not appear" in ask(client, incident, "Show 8.8.8.8")["unknowns"][0]
    off = ask(client, incident, "What is the weather like?")
    assert not off["facts"] and "can't answer" in off["lead"]


def test_never_confirms_a_compromise(client, incident):
    a = ask(client, incident, "Was the account hacked?")
    assert "not enough evidence" in a["lead"]


class FakeModel:
    name = "fake"

    def __init__(self, reply):
        self.reply = reply

    def complete(self, system, user):
        self.prompt = user
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply if isinstance(self.reply, str) else json.dumps(self.reply)


def use(monkeypatch, reply):
    model = FakeModel(reply)
    monkeypatch.setattr(assistant, "get_provider", lambda: model)
    return model


def test_model_inventions_are_removed(client, incident, monkeypatch):
    e = incident["events"][0]
    good = {"text": "The first event is a login attempt.", "events": [e["event_id"]]}
    model = use(monkeypatch, {"lead": "Here is what the records show.", "facts": [
        good, {"text": "Made-up event.", "events": ["EVT-99999"]}, {"text": "Traffic from 8.8.8.8.", "events": [e["event_id"]]},
        {"text": "It began at 23:59:58.", "events": [e["event_id"]]}, {"text": "john.doe was involved.", "events": [e["event_id"]]}, {"text": "No source given.", "events": []}],
        "interpretations": [{"text": "The account is compromised.", "events": [e["event_id"]]}, {"text": "The account may be compromised.", "events": [e["event_id"]]}],
        "unknowns": [], "next_steps": []})
    a = ask(client, incident, "What happened?")
    assert a["provider"] == "fake" and [f["text"] for f in a["facts"]] == [good["text"]]
    assert [i["text"] for i in a["interpretations"]] == ["The account may be compromised."]
    assert a["verification"]["removed_statements"] == 6
    assert e["event_id"] in model.prompt and "scenario" not in model.prompt


@pytest.mark.parametrize("reply", ["not json", "[]", {"lead": "Breach from 8.8.8.8", "facts": []}, {"lead": "ok", "facts": "x"}, providers.ProviderError("offline")])
def test_unusable_model_falls_back(client, incident, monkeypatch, reply):
    use(monkeypatch, reply)
    a = ask(client, incident, "What happened?")
    assert a["provider"] == "evidence_rules" and a["facts"] and a["fallback_reason"]


def test_openai_compatible_provider(settings, monkeypatch):
    settings(llm_provider="openai_compatible", llm_model="m", llm_base_url="http://llm.test/v1", llm_api_key="k")
    seen = {}

    def post(url, json, headers, timeout):
        seen.update(url=url, auth=headers["Authorization"], model=json["model"])
        return httpx.Response(200, json={"choices": [{"message": {"content": "hi"}}]}, request=httpx.Request("POST", url))
    monkeypatch.setattr(providers.httpx, "post", post)
    assert providers.get_provider().complete("s", "u") == "hi"
    assert seen == {"url": "http://llm.test/v1/chat/completions", "auth": "Bearer k", "model": "m"}
    monkeypatch.setattr(providers.httpx, "post", lambda *a, **k: (_ for _ in ()).throw(httpx.ConnectError("no")))
    with pytest.raises(providers.ProviderError):
        providers.get_provider().complete("s", "u")
