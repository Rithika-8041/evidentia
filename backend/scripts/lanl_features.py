"""Step 1 of the improved LANL experiment: read the logins and compute the movement clues over the whole network.

    python -m scripts.lanl_features ~/Downloads/auth.txt.gz ~/Downloads/redteam.txt.gz ~/Downloads/lanl_dev.npz

Days 1 to 9 are for development. Later days are locked for the final test and need --final.
All people in the log are used. Computer accounts are skipped. A login that repeats on the same day (same account, computers,
method and result) is kept once, at its first occurrence.
"""
from __future__ import annotations

import argparse
from array import array
from pathlib import Path
from time import perf_counter

import numpy as np

from app.movement.tracker import NAMES, MovementTracker
from scripts.prepare_lanl import lines, read_redteam

DEVELOPMENT_DAYS = 9


def compute(auth: Path, redteam: dict, last_day: int, progress=lambda s: None) -> dict[str, np.ndarray]:
    tracker = MovementTracker()
    features, times, sources, accounts, attack = array("f"), array("i"), array("i"), array("i"), array("b")
    today: dict[tuple, int] = {}
    day, high, read, found = -1, last_day * 86400, 0, 0
    for line in lines(auth):
        read += 1
        if read % 5_000_000 == 0:
            progress(f"{read:,} lines read, day {day + 1}, {len(times):,} different logins")
        comma = line.find(",") + 1
        if line[comma:comma + 1] != "U":
            if comma and line[:comma - 1].isdigit() and int(line[:comma - 1]) >= high:
                break
            continue
        p = line.rstrip("\n").split(",")
        if len(p) != 9 or p[7] != "LogOn" or not p[0].isdigit():
            continue
        time = int(p[0])
        if time >= high:
            break
        if time // 86400 != day:
            day = time // 86400
            today.clear()
        hit = (p[0], p[1], p[3], p[4]) in redteam or (p[0], p[2], p[3], p[4]) in redteam
        found += hit
        key = (p[1], p[3], p[4], p[5], p[8])
        if (row := today.get(key)) is not None:
            if hit:
                attack[row] = 1
            continue
        today[key] = len(times)
        features.extend(tracker.update(time, p[1], p[3], p[4], p[5], p[8] == "Success"))
        times.append(time)
        sources.append(tracker.id("c" + p[3]))
        accounts.append(tracker.id("u" + p[1]))
        attack.append(hit)
    return {"x": np.frombuffer(features, dtype=np.float32).reshape(-1, len(NAMES)), "time": np.frombuffer(times, dtype=np.int32),
            "source": np.frombuffer(sources, dtype=np.int32), "account": np.frombuffer(accounts, dtype=np.int32),
            "attack": np.frombuffer(attack, dtype=np.int8).astype(bool), "names": np.array(NAMES), "last_day": np.array(day + 1), "redteam_found": np.array(found)}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("auth", type=Path)
    p.add_argument("redteam", type=Path)
    p.add_argument("target", type=Path)
    p.add_argument("--days", type=int, default=DEVELOPMENT_DAYS)
    p.add_argument("--final", action="store_true", help="allow the locked days")
    a = p.parse_args()
    if a.days > DEVELOPMENT_DAYS and not a.final:
        raise SystemExit(f"Days after {DEVELOPMENT_DAYS} are locked for the final test. Add --final only when the model is finished.")
    redteam = read_redteam(a.redteam)
    print(f"Reading days 1 to {a.days}. This takes several minutes...")
    start = perf_counter()
    data = compute(a.auth, redteam, a.days, print)
    if not len(data["time"]):
        raise SystemExit("No logins were found.")
    np.savez(a.target if a.target.suffix == ".npz" else a.target.with_suffix(".npz"), **data)
    expected = sum(int(t) < a.days * 86400 for t, *_ in redteam)
    print(f"\n{len(data['time']):,} different logins of {len(np.unique(data['account'])):,} people over {int(data['last_day'])} days, in {(perf_counter() - start) / 60:.0f} minutes.")
    print(f"Attack logins: {int(data['redteam_found'])} of {expected} listed, {int(data['attack'].sum())} after removing repeats. Saved to {a.target}")
    if int(data["last_day"]) < a.days:
        print(f"The file ended on day {int(data['last_day'])}, so the download is incomplete.")


if __name__ == "__main__":
    main()
