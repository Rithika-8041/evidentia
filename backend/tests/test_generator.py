import ipaddress
from collections import Counter

import pytest
from pydantic import ValidationError

from app.detection.ml_detector import TEST_SEEDS, TRAIN_SEEDS, VALIDATION_SEEDS
from app.synthetic.generator import AMBIGUOUS, BENIGN, MALICIOUS, GeneratorParams, generate
from scripts.benchmark import BENCHMARK_SEEDS, CALIBRATION_SEEDS

DOCUMENTATION = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def test_size_order_and_reproducibility():
    rows = generate(GeneratorParams(events=2000, seed=5))
    assert len(rows) == 2000 and rows == generate(GeneratorParams(events=2000, seed=5)) != generate(GeneratorParams(events=2000, seed=6))
    assert [r["timestamp"] for r in rows] == sorted(r["timestamp"] for r in rows)


def test_every_scenario_and_label_is_present():
    rows = generate(GeneratorParams())
    assert {r["scenario_type"] for r in rows} == set(MALICIOUS + BENIGN + AMBIGUOUS) | {"normal_employee_login"}
    share = Counter(r["label"] for r in rows)
    assert 0.10 < share["malicious"] / len(rows) < 0.16


def test_only_documentation_addresses():
    for r in generate(GeneratorParams(events=500)):
        assert any(ipaddress.ip_address(r["source_ip"]) in n for n in DOCUMENTATION)


def test_reserved_seeds_are_disjoint_and_refused():
    groups = [TRAIN_SEEDS, VALIDATION_SEEDS, TEST_SEEDS, CALIBRATION_SEEDS, BENCHMARK_SEEDS]
    assert len(set().union(*groups)) == sum(map(len, groups))
    with pytest.raises(ValidationError):
        GeneratorParams(seed=TRAIN_SEEDS[0])
