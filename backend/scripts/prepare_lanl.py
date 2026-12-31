"""Turn the Los Alamos (LANL) login data into a file Evidentia can read.

    python -m scripts.prepare_lanl ~/Downloads/auth.txt.gz ~/Downloads/redteam.txt.gz ~/Downloads/lanl_small.csv

Reads the 7 GB file as a stream and stops after --days, so a download that was cancelled halfway works too.

How millions of events become a small file
* Real accounts repeat the same login thousands of times a day. Each combination of user, source computer, target computer and
  result is kept once per day, at its first occurrence. The same rule applies to attacks, so it gives nothing away.
* Whole users are kept or dropped, because an account's history is what makes an event unusual. Users touched by the red team come
  first, using at most 60% of --rows. Other users, picked in a fixed random order, fill the rest.

What the result means
* label        malicious = listed in redteam.txt. Everything else is called normal, although LANL does not promise that.
* scenario_id  LANL has no incident IDs. Red-team events from one computer on one day are treated as one incident here.
* timestamp    LANL does not publish the calendar date or the hour at which its clock starts. The dates here are invented,
               so weekend and after-hours signals mean nothing on this data.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import heapq
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

START = datetime(2015, 1, 5, tzinfo=timezone.utc)  # invented, see above
COLUMNS = ["timestamp", "username", "host", "event_type", "resource", "status", "label", "scenario_type", "scenario_id"]


def lines(path: Path):
    """Yield lines from a .gz or plain file. A cut-off .gz simply ends early."""
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="ascii", errors="replace") as f:
        try:
            yield from f
        except (EOFError, gzip.BadGzipFile):
            print("The file ends in the middle, so only the downloaded part was used.", file=sys.stderr)


def read_redteam(path: Path) -> dict[tuple[str, str, str, str], str]:
    out = {}
    for line in lines(path):
        parts = line.strip().split(",")
        if len(parts) == 4 and parts[0].isdigit():
            time, user, source, target = parts
            out[(time, user, source, target)] = f"redteam-{source}-day{int(time) // 86400 + 1:02d}"
    if not out:
        raise SystemExit("No red-team events were found. Is the second file redteam.txt.gz?")
    return out


def priority(user: str) -> int:
    return int.from_bytes(hashlib.sha256(user.encode()).digest()[:8], "big")  # a fixed random order, the same on every computer


def select(auth: Path, redteam: dict, first_day: int, last_day: int, max_rows: int, progress=lambda s: None) -> tuple[dict[str, list], dict]:
    attacked = {user for (time, user, _, _) in redteam if first_day <= int(time) // 86400 + 1 <= last_day}
    kept: dict[str, list] = defaultdict(list)
    dropped: set[str] = set()
    heap: list[tuple[int, str]] = []  # users the red team did not touch, the next one to give up first
    today: dict[tuple, list] = {}  # what was already kept on the current day
    current_day = -1
    others = read = raw = matched = 0
    low, high = (first_day - 1) * 86400, last_day * 86400
    for line in lines(auth):
        read += 1
        if read % 5_000_000 == 0:
            progress(f"{read:,} lines read, day {int(line.split(',', 1)[0]) // 86400 + 1}")
        user_start = line.find(",") + 1
        # Computer accounts (C123$) and system accounts are most of the file. Skip them before splitting the line.
        if line[user_start:user_start + 1] != "U":
            if user_start and line[:user_start - 1].isdigit() and int(line[:user_start - 1]) >= high:
                break
            continue
        p = line.rstrip("\n").split(",")
        if len(p) != 9 or not p[0].isdigit():
            continue
        time = int(p[0])
        if time >= high:
            break
        if time < low or p[7] != "LogOn":
            continue
        user = p[1]
        if user in dropped:
            continue
        raw += 1
        if time // 86400 != current_day:
            current_day = time // 86400
            today.clear()
        incident = redteam.get((p[0], user, p[3], p[4])) or redteam.get((p[0], p[2], p[3], p[4]))
        matched += incident is not None
        key = (user, p[3], p[4], p[8])
        if key in today:
            today[key][5] = today[key][5] or incident
            continue
        if user not in kept and user not in attacked:
            heapq.heappush(heap, (-priority(user), user))
        today[key] = event = [time, p[3], p[4], p[7], p[8], incident]
        kept[user].append(event)
        others += user not in attacked
        while others > max_rows and heap:
            others -= _drop(kept, dropped, heap)

    # Users touched by the red team: if they are still too many, give up those with the most events per attack.
    attacks = lambda u: sum(e[5] is not None for e in kept[u])
    size = sum(len(kept[u]) for u in attacked & set(kept))
    skipped = 0
    for user in sorted(attacked & set(kept), key=lambda u: (-len(kept[u]) / max(attacks(u), 0.1), u)):
        if size <= 0.6 * max_rows:
            break
        size -= len(kept.pop(user))
        skipped += 1
    while others > max_rows - size and heap:
        others -= _drop(kept, dropped, heap)
    expected = sum(first_day <= int(t) // 86400 + 1 <= last_day for (t, _, _, _) in redteam)
    return dict(kept), {"lines_read": read, "raw_events": raw, "events": size + others, "users": len(kept), "attacked_users": len(attacked & set(kept)), "attacked_skipped": skipped,
                        "redteam_found": matched, "redteam_expected": expected, "attack_rows": sum(attacks(u) for u in kept)}


def _drop(kept: dict[str, list], dropped: set[str], heap: list) -> int:
    _, victim = heapq.heappop(heap)
    dropped.add(victim)
    return len(kept.pop(victim))


def write(kept: dict[str, list], target: Path) -> None:
    rows = sorted((e[0], user, *e[1:]) for user, events in kept.items() for e in ((x[0], *x[1:5], x[5] or "") for x in events))
    with open(target, "w", newline="") as f:
        out = csv.writer(f)
        out.writerow(COLUMNS)
        for time, user, source, computer, kind, status, incident in rows:
            out.writerow([(START + timedelta(seconds=time)).strftime("%Y-%m-%dT%H:%M:%SZ"), user, source, "login" if kind == "LogOn" else "logout", computer,
                          "success" if status == "Success" else "failure", "malicious" if incident else "normal", "redteam_login" if incident else "normal_login", incident])


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("auth", type=Path)
    p.add_argument("redteam", type=Path)
    p.add_argument("target", type=Path)
    p.add_argument("--first-day", type=int, default=1)
    p.add_argument("--days", type=int, default=9, help="how many days to read, starting at --first-day")
    p.add_argument("--rows", type=int, default=45_000)
    a = p.parse_args()
    redteam = read_redteam(a.redteam)
    print(f"{len(redteam)} red-team events listed. Reading {a.auth.name}, which can take several minutes...")
    kept, info = select(a.auth, redteam, a.first_day, a.first_day + a.days - 1, a.rows, print)
    if not kept:
        raise SystemExit("No user logins were found in that range.")
    write(kept, a.target)
    print(f"\n{info['events']:,} events of {info['users']:,} users written to {a.target}")
    print(f"Of these users, {info['attacked_users']} were touched by the red team" + (f" ({info['attacked_skipped']} more were left out, because they are too active)." if info["attacked_skipped"] else "."))
    print(f"Red-team logins found: {info['redteam_found']} of {info['redteam_expected']} listed for these days. After removing repeats, the file has {info['attack_rows']} attack events.")
    if not info["attack_rows"]:
        print("No attack is included, so Evidentia could not be scored on this file. Download more of auth.txt.gz or use more --days.")


if __name__ == "__main__":
    main()
