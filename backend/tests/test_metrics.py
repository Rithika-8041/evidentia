"""Metrics checked against numbers worked out by hand."""
import pytest

from app.evaluation.metrics import evaluate


def truth(**groups):
    """truth(A=[1, 2]) marks events 1 and 2 as malicious incident A. 'normal', 'odd' and 'maybe' are special."""
    label = {"normal": "normal", "odd": "benign_anomaly", "maybe": "ambiguous"}
    return {k: {"label": label.get(name, "malicious"), "scenario_type": f"type_{name}", "scenario_id": None if name == "normal" else name}
            for name, keys in groups.items() for k in keys}


T = truth(A=[1, 2, 3, 4], B=[5, 6], normal=[7, 8, 9], odd=[10], maybe=[11])


def test_perfect():
    m = evaluate([[1, 2, 3, 4], [5, 6]], {1, 2, 3, 4, 5, 6}, T)
    assert m["detection"]["f1"] == m["incidents"]["f1"] == m["grouping"]["f1"] == m["pairwise"]["f1"] == 1
    assert m["confusion"] == {"tp": 6, "fp": 0, "fn": 0, "tn": 4}


def test_mixed_result():
    m = evaluate([[1, 2, 3, 7], [10]], {1, 2, 3, 7, 10}, T)
    assert m["confusion"] == {"tp": 3, "fp": 2, "fn": 3, "tn": 2}
    assert m["detection"]["precision"] == pytest.approx(3 / 5) and m["detection"]["recall"] == pytest.approx(3 / 6)
    i = m["incidents"]
    assert (i["correct"], i["missed"], i["false_positive"], i["merged"]) == (1, 1, 1, 0)  # overlap for A is 3/5
    assert m["pairwise"]["precision"] == pytest.approx(3 / 6) and m["pairwise"]["recall"] == pytest.approx(3 / 7)
    # B-cubed: 3 events at 3/4 purity, one at 1/4, one at 1; completeness 3 x 3/4 over 6 events
    assert m["grouping"]["precision"] == pytest.approx((3 * 0.75 + 0.25 + 1) / 5) and m["grouping"]["recall"] == pytest.approx(2.25 / 6)


def test_merging_everything_is_punished():
    m = evaluate([[1, 2, 3, 4, 5, 6]], set(), T)
    assert m["detection"]["f1"] == 1 and m["incidents"]["merged"] == 1
    assert m["pairwise"]["precision"] == pytest.approx(7 / 15) and m["incidents"]["correct"] == 1 and m["incidents"]["partial"] == 1


def test_splitting_is_punished():
    m = evaluate([[1, 2], [3, 4], [5, 6]], set(), T)
    assert m["pairwise"]["precision"] == 1 and m["pairwise"]["recall"] == pytest.approx(3 / 7)


def test_ambiguous_events_do_not_count():
    a, b = evaluate([[1, 2, 3, 4]], set(), T), evaluate([[1, 2, 3, 4, 11]], set(), T)
    assert a["confusion"] == b["confusion"] and a["pairwise"] == b["pairwise"] and b["ambiguous"]["in_incidents"] == 1
    assert evaluate([[11]], set(), T)["incidents"]["false_positive"] == 0


def test_undefined_is_none_not_zero():
    m = evaluate([], set(), truth(normal=[1, 2]))
    assert m["detection"]["precision"] is None and m["detection"]["recall"] is None and m["incidents"]["f1"] is None
    assert evaluate([], set(), T)["detection"]["recall"] == 0
