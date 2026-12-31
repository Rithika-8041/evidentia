from pathlib import Path

import pytest

from app.flows.adapters import UNSW_RAW_COLUMNS, CicIds2017, UnswNb15, detect, headerless_header
from tests.conftest import API

SAMPLES = Path(__file__).resolve().parents[2] / "samples"
CIC = {" Destination Port": "80", " Flow Duration": "2000000", " Total Fwd Packets": "4", " Total Backward Packets": "2", "Total Length of Fwd Packets": "400",
       " Total Length of Bwd Packets": "100", "Flow Bytes/s": "Infinity", " Label": "DoS Hulk"}


def test_cic_mapping_units_and_labels():
    r = CicIds2017().convert([CIC, {**CIC, " Label": "BENIGN"}, dict(CIC), {**CIC, " Flow Duration": "-1"}]).rows
    f = r[0].features
    assert (f["duration_s"], f["packets_per_s"], f["bytes_per_s"], f["fwd_mean_size"]) == (2.0, 3.0, 250.0, 100.0)
    assert r[0].label == (True, "DoS Hulk") and r[1].label[0] is False and " Label" not in r[0].raw
    assert [x.outcome for x in r] == ["processed", "processed", "duplicate", "rejected"]


def test_zero_duration_never_produces_infinity():
    assert CicIds2017().convert([{**CIC, " Flow Duration": "0"}]).rows[0].features["bytes_per_s"] == 0


def test_unsw_mapping_and_detection():
    row = {"id": "1", "dur": "0.5", "spkts": "2", "dpkts": "2", "sbytes": "100", "dbytes": "300", "attack_cat": "Exploits", "label": "1"}
    assert isinstance(detect(list(row)), UnswNb15) and isinstance(detect(list(CIC)), CicIds2017)
    out = UnswNb15().convert([row]).rows[0]
    assert out.label == (True, "Exploits") and out.features["dst_port_wellknown"] == -1 and "attack_cat" not in out.raw
    assert detect(["timestamp", "username", "event_type", "status"]) is None


def test_unsw_raw_files_without_header():
    line = ",".join(["59.166.0.0", "1390", "149.171.126.6", "53", "udp"] + ["0"] * 43 + ["1"])
    assert len(UNSW_RAW_COLUMNS) == 49 and headerless_header(line) == UNSW_RAW_COLUMNS
    assert headerless_header("a,b,c") is None


@pytest.mark.parametrize("name", ["cic_ids2017_format.csv", "unsw_nb15_format.csv"])
def test_flow_pipeline_is_separate(client, analysed, name):
    d = client.post(f"{API}/datasets/upload", files={"file": (name, (SAMPLES / name).read_bytes())}).json()
    assert d["kind"] == "network_flow"
    r = client.post(f"{API}/runs", json={"dataset_id": d["id"], "engine": "evidentia"})
    assert r.status_code == 409 and "flow analysis" in r.json()["detail"]
    result = client.post(f"{API}/datasets/{d['id']}/flows/analyse").json()
    assert result["train_flows"] + result["test_flows"] == d["event_count"]
    for m in result["models"].values():
        assert sum(m["confusion"].values()) == result["test_flows"]
    assert client.post(f"{API}/datasets/{analysed['dataset']['id']}/flows/analyse").status_code == 409
