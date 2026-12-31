import csv
import gzip

import pytest

from app.detection.context import ContextConfig, Timeline
from app.detection.rules import RuleConfig, run_rules
from app.ingestion.upload import parse_file
from app.normalisation.event_schema import EventRecord, normalise_rows
from scripts.prepare_lanl import read_redteam, select, write


@pytest.fixture
def files(tmp_path):
    day = 86400
    rows = [(d * day + 100 + n, f"U{n}@DOM1", f"U{n}@DOM1", f"C{n}", "C900", "Kerberos", "Network", "LogOn", "Success") for d in range(3) for n in range(30)]
    rows += [(50, "C1$@DOM1", "C1$@DOM1", "C1", "C2", "?", "?", "LogOn", "Success"), (60, "U1@DOM1", "U1@DOM1", "C1", "C2", "?", "?", "TGS", "Success"),
             (2 * day + 500, "U5@DOM1", "U5@DOM1", "C17693", "C44", "NTLM", "Network", "LogOn", "Success"), (9 * day, "U1@DOM1", "U1@DOM1", "C1", "C2", "?", "?", "LogOn", "Fail")]
    auth, red = tmp_path / "auth.txt.gz", tmp_path / "redteam.txt.gz"
    with gzip.open(auth, "wt") as f:
        f.writelines(",".join(map(str, r)) + "\n" for r in sorted(rows))
    with gzip.open(red, "wt") as f:
        f.write(f"{2 * day + 500},U5@DOM1,C17693,C44\n{8 * day},U9@DOM1,C17693,C1\n")
    return auth, red, tmp_path / "out.csv"


def test_conversion_labels_and_loads(files):
    auth, red, out = files
    kept, info = select(auth, read_redteam(red), 1, 3, 1000)
    assert (info["events"], info["users"], info["redteam_found"], info["redteam_expected"]) == (91, 30, 1, 1)
    write(kept, out)
    bad = [r for r in csv.DictReader(open(out)) if r["label"] == "malicious"]
    assert [(r["username"], r["host"], r["resource"], r["scenario_id"]) for r in bad] == [("U5@DOM1", "C17693", "C44", "redteam-C17693-day03")]
    rows, _ = normalise_rows(parse_file("lanl.csv", out.read_bytes()).rows)
    timeline = Timeline([EventRecord(key=r.row_number, **r.event) for r in rows], ContextConfig())
    hits = [h for h in run_rules(timeline, RuleConfig()) if h.rule == "unfamiliar_ip"]
    assert len(hits) == 1 and "C17693, a computer not seen" in hits[0].explanation


def test_row_limit_drops_whole_users_but_not_attacked_ones(files):
    auth, red, _ = files
    kept, info = select(auth, read_redteam(red), 1, 3, 20)
    assert info["events"] <= 20 and "U5@DOM1" in kept and len(kept) > 1 and all(len(v) == 3 for u, v in kept.items() if u != "U5@DOM1")


def test_very_active_attacked_users_fit(tmp_path):
    """The real data has attacked users with thousands of logins a day. The file must stay small and keep others to compare with."""
    rows, red = [], []
    for d in range(3):
        for n in range(20):
            rows += [(d * 86400 + k, f"U{n}@D", f"U{n}@D", f"C{n}", f"C{500 + k % (400 if n == 0 else 5)}", "?", "?", "LogOn", "Success") for k in range(2000)]
        rows += [(d * 86400 + 9, f"U{n}@D", f"U{n}@D", f"C{n}", "C900", "?", "?", "LogOn", "Success") for n in range(100, 300)]
    for n in range(10):
        rows += [(2 * 86400 + 3000 + k, f"U{n}@D", f"U{n}@D", "C17693", f"C{n}", "?", "?", "LogOn", "Success") for k in (0, 1)]
        red += [f"{2 * 86400 + 3000 + k},U{n}@D,C17693,C{n}\n" for k in (0, 1)]
    (tmp_path / "auth.txt").write_text("".join(",".join(map(str, r)) + "\n" for r in sorted(rows)))
    (tmp_path / "red.txt").write_text("".join(red))
    kept, info = select(tmp_path / "auth.txt", read_redteam(tmp_path / "red.txt"), 1, 3, 600)
    assert info["redteam_found"] == 20 and info["events"] == sum(map(len, kept.values())) <= 600
    assert info["attacked_skipped"] == 1 and "U0@D" not in kept and info["attack_rows"] == 9, "only the one extremely active user is given up"
    assert info["users"] > 100, "users without attacks are needed for comparison"


def test_cut_off_download_still_works(files):
    auth, red, _ = files
    auth.write_bytes(auth.read_bytes()[:-30])
    assert select(auth, read_redteam(red), 1, 3, 1000)[1]["events"] > 0
