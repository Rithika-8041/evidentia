import gzip
import os
import subprocess
import sys

import numpy as np
import pytest

from app.movement.evaluation import daily_list
from app.movement.generator import generate_domain_log
from app.movement.tracker import FEATURES, NAMES, MovementTracker
from scripts.lanl_features import compute
from scripts.prepare_lanl import read_redteam

DAY = 86400


def clues(tracker, *login):
    return dict(zip(NAMES, tracker.update(*login), strict=True))


def test_new_and_known_places():
    t = MovementTracker()
    t.update(0, "ana", "PC1", "SRV1", "Kerberos", True)
    known = clues(t, 2 * DAY, "ana", "PC1", "SRV1", "Kerberos", True)
    assert not known["source_new"] and not known["target_new"] and not known["route_new"] and known["account_days"] == 2
    moved = clues(t, 2 * DAY + 5, "ana", "PC9", "SRV9", "NTLM", True)
    assert moved["source_new"] and moved["target_new"] and moved["route_new"] and moved["ntlm"] and moved["method_new"]


def test_many_accounts_on_one_computer_and_forgetting():
    t = MovementTracker()
    for n in range(5):
        last = clues(t, n, f"u{n}", "PC9", f"S{n}", "NTLM", True)
    assert last["new_accounts_on_source_24h"] == pytest.approx(np.log1p(5)) == last["new_routes_from_source_24h"]
    later = clues(t, 2 * DAY, "u0", "PC9", "S0", "NTLM", True)
    assert later["new_accounts_on_source_24h"] == 0


def test_clues_only_look_back_and_ignore_names():
    log = [x[:6] for x in generate_domain_log(1, users=60, days=4, attacks=2)]
    a, b, c = MovementTracker(), MovementTracker(), MovementTracker()
    full = [a.update(*x) for x in log]
    assert [b.update(*x) for x in log[:300]] == full[:300], "later logins must not change earlier clues"
    assert [c.update(t, u[::-1] + "x", "z" + s, "q" + d, m, ok) for t, u, s, d, m, ok in log] == full, "renaming everything must change nothing"
    assert not {"account", "source", "target", "time"} & set(FEATURES)


def test_daily_list_groups_ranks_and_limits():
    source = np.array([1, 1, 1, 2, 3, 1]); day = np.array([1, 1, 1, 1, 1, 2])
    score, attack = np.array([.4, .4, .4, .9, .1, .2]), np.array([1, 1, 1, 0, 0, 0], dtype=bool)
    r = daily_list(score, source, day, attack, 1)
    assert (r["attack_logins_found"], r["attack_groups_found"], r["shown"], r["median_rank"]) == (3, 1, 2, 1)  # 3 x 0.4 beats one 0.9
    assert daily_list(np.array([1, 0, 0, 1, 1, 0.0]), source, day, attack, 1)["median_rank"] == 3, "a tie is not a win"


def test_whole_pipeline_reads_lanl_format(tmp_path):
    rows = [(d * DAY + n, f"U{n}@D", f"U{n}@D", f"C{n}", "C900", "Kerberos", "Network", "LogOn", "Success") for d in range(3) for n in range(20) for _ in range(2)]
    rows += [(5, "C1$@D", "C1$@D", "C1", "C2", "?", "?", "LogOn", "Success"), (2 * DAY + 99, "U3@D", "U3@D", "C77", "C5", "NTLM", "Network", "LogOn", "Success")]
    with gzip.open(tmp_path / "auth.txt.gz", "wt") as f:
        f.writelines(",".join(map(str, r)) + "\n" for r in sorted(rows))
    (tmp_path / "red.txt").write_text(f"{2 * DAY + 99},U3@D,C77,C5\n")
    d = compute(tmp_path / "auth.txt.gz", read_redteam(tmp_path / "red.txt"), 9)
    assert len(d["x"]) == 61 and d["attack"].sum() == 1 and d["x"][d["attack"]][0][NAMES.index("source_new")] == 1
    assert len(compute(tmp_path / "auth.txt.gz", read_redteam(tmp_path / "red.txt"), 2)["x"]) == 40


def test_generated_logs_are_identical_in_every_run():
    code = "import hashlib; from app.movement.generator import generate_domain_log as g; print(hashlib.sha256(repr(g(3, 80, 5, 3)).encode()).hexdigest())"
    runs = {subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONHASHSEED": s}, capture_output=True, text=True, check=True).stdout for s in ("1", "2")}
    assert len(runs) == 1
