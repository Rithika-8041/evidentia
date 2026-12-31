import dataclasses

import pytest

from app.correlation.event_correlator import CorrelationConfig, components, score_pair
from app.detection.baseline import BaselineConfig, run_baseline
from app.detection.context import ContextConfig, Timeline
from app.detection.evidentia import EvidentiaConfig, run_evidentia
from app.detection.ml_detector import synthetic_events
from app.detection.rules import RuleConfig, run_rules
from app.normalisation.event_schema import EventRecord

DAY = 3 * 1440


def rules(log):
    timeline = Timeline(log.events, ContextConfig())
    return {(h.rule, timeline.events[h.index].key) for h in run_rules(timeline, RuleConfig())}


def fired(log):
    return {r for r, _ in rules(log)}


def test_engines_cannot_see_labels():
    assert not {f.name for f in dataclasses.fields(EventRecord)} & {"label", "scenario_id", "scenario_type", "truth"}


def test_failed_login_threshold(log):
    for i in range(3):
        log.add(i, status="failure")
    assert "repeated_failed_logins" not in fired(log)
    log.add(3, status="failure")
    assert {k for r, k in rules(log) if r == "repeated_failed_logins"} == {1, 2, 3, 4}


def test_slow_failures_outside_the_window_do_not_fire(log):
    for i in range(6):
        log.add(i * 10, status="failure")
    assert "repeated_failed_logins" not in fired(log)


def test_success_after_failures(log):
    for i in range(4):
        log.add(i, status="failure")
    last = log.add(5)
    assert ("success_after_failures", last) in rules(log)


def test_one_address_many_accounts(log):
    for i, u in enumerate("abcd"):
        log.add(i, user=u, ip="203.0.113.9", status="failure")
    assert "multi_account_ip" in fired(log)


def test_unfamiliar_address_needs_history(log):
    log.add(0)
    log.add(10, ip="203.0.113.9")
    assert "unfamiliar_ip" not in fired(log), "a brand-new account has no baseline to compare with"
    new = log.history().add(DAY, ip="203.0.113.10")
    assert ("unfamiliar_ip", new) in rules(log)


def test_denials_after_hours_and_sensitive(log):
    for i in range(4):
        log.add(i, kind="file_access", status="denied", resource=f"/x/{i}")
    late = log.add(14 * 60, kind="file_access", resource="/finance/payroll")
    found = rules(log)
    assert "repeated_denials" in fired(log) and {("after_hours", late), ("sensitive_access", late)} <= found


def test_baseline_groups_by_window(log):
    for start in (0, 300):
        for i in range(8):
            log.add(start + i, status="failure")
    result = run_baseline(log.events, BaselineConfig(group_window_min=30))
    assert [len(g.event_keys) for g in result.incidents] == [8, 8]
    assert len(run_baseline(log.events, BaselineConfig(group_window_min=600)).incidents) == 1


def pair(log, a, b):
    t = Timeline(log.events, ContextConfig())
    return score_pair(t, t.by_key[a], t.by_key[b], CorrelationConfig())


def test_time_alone_never_links(log):
    a, b = log.add(0, "ana", "192.0.2.1", host="A"), log.add(0.1, "bob", "192.0.2.2", host="B")
    assert pair(log, a, b) is None


def test_shared_evidence_adds_up_and_is_explained(log):
    a, b = log.add(0, ip="203.0.113.5", status="failure"), log.add(1, ip="203.0.113.5")
    score, factors, why = pair(log, a, b)
    assert score == pytest.approx(sum(factors.values())) and score > 0.9
    assert "same account" in why and "failed login followed by a successful login" in why


def test_different_origin_lowers_the_score(log):
    a, b = log.add(0, ip="203.0.113.5", host="X", status="failure"), log.add(1, ip="192.0.2.10", host="Y")
    score, factors, _ = pair(log, a, b)
    assert factors["different_origin"] < 0 and score < CorrelationConfig().link_threshold


def test_components():
    assert components([1, 2, 3, 4], [(1, 2), (2, 3)]) == [[1, 2, 3], [4]]


@pytest.mark.parametrize("model", ["auto", "logistic_regression", "off"])
def test_evidentia_structure(model):
    events, _ = synthetic_events(77)
    result = run_evidentia(events, EvidentiaConfig(ml_model=model))
    keys = [k for g in result.groups for k in g.event_keys]
    assert len(keys) == len(set(keys)), "an event belongs to one group at most"
    alerted = {a.event_key for a in result.alerts}
    for g in result.groups:
        assert alerted & set(g.event_keys) and set(g.context_keys).isdisjoint(alerted) and g.reasons
        for l in g.links:
            assert {l.source_key, l.target_key} <= set(g.event_keys) and l.explanation and l.score >= CorrelationConfig().link_threshold - 1e-3
    assert all(0 <= a.confidence <= 1 and a.explanation for a in result.alerts)


def test_runs_are_deterministic_and_order_independent():
    events, _ = synthetic_events(78)
    for run, cfg in ((run_baseline, BaselineConfig()), (run_evidentia, EvidentiaConfig())):
        a, b = run(events, cfg), run(list(reversed(events)), cfg)
        assert [sorted(g.event_keys) for g in a.incidents] == [sorted(g.event_keys) for g in b.incidents]


def test_empty_and_sparse_input(log):
    log.add(0, user=None, ip="203.0.113.1", host=None, status="failure")
    for events in ([], log.events):
        assert run_baseline(events, BaselineConfig()).incidents == []
        run_evidentia(events, EvidentiaConfig())


def test_attackers_on_one_server_stay_apart(log):
    """In a server log every line names the same host. That must not merge unrelated attackers."""
    for n, ip in enumerate(["203.0.113.1", "203.0.113.2", "203.0.113.3"]):
        for k in range(8):
            log.add(n * 2 + k * 0.1, user="root", ip=ip, status="failure", host="server")
    for n in range(5):
        log.add(300 + n, user=f"u{n}", ip="192.0.2.1", host="server")
    groups = [g for g in run_evidentia(log.events, EvidentiaConfig()).incidents]
    by_key = {e.key: e.source_ip for e in log.events}
    assert len(groups) == 3 and all(len({by_key[k] for k in g.event_keys}) == 1 for g in groups)
