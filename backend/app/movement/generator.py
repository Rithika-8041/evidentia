"""Generated company login logs in which attackers use stolen accounts.

Written from general knowledge of how such attacks work, not by copying the LANL answers. The harmless lookalikes matter most:
administrators who reach many computers, new laptops, borrowed desks, jump servers shared by a team, and new servers.
"""
from __future__ import annotations

import random

DAY = 86400


def generate_domain_log(seed: int, users: int = 500, days: int = 12, attacks: int = 10) -> list[tuple]:
    """Return sorted (time, account, source, target, method, ok, incident or None)."""
    r = random.Random(seed)
    rows: list[tuple] = []
    computers = [f"PC{i}" for i in range(int(users * 1.5))]
    servers = [f"SRV{i}" for i in range(max(20, users // 8))]
    common, jump = servers[:4], servers[4:7]
    people = [f"P{i}" for i in range(users)]
    home = {p: computers[i] for i, p in enumerate(people)}
    team = {p: r.sample(servers[7:], r.choice([1, 2, 3, 5])) for p in people}
    activity = {p: min(r.lognormvariate(1.7, 0.7), 40) for p in people}
    admins = r.sample(people, max(3, users // 25))  # a list, because the order of a set changes from run to run
    legacy = {p for p in people if r.random() < 0.15}  # their software still uses NTLM

    def add(t, person, source, target, incident=None, ntlm=0.06, fail=0.012):
        method = "NTLM" if r.random() < (0.5 if person in legacy else ntlm) else r.choice(["Kerberos", "Kerberos", "Negotiate"])
        rows.append((int(t), person, source, target, method, r.random() >= fail, incident))

    def work_time(day):
        return day * DAY + min(max(r.gauss(12.5, 3), 0), 23.9) * 3600

    for day in range(days):
        weekend = day % 7 >= 5
        for p in people:
            if r.random() < (0.85 if weekend else 0.12):
                continue
            for _ in range(max(1, int(r.gauss(activity[p], 2)))):
                x = r.random()
                target = r.choice(common) if x < 0.45 else r.choice(team[p]) if x < 0.96 else r.choice(servers)
                add(work_time(day), p, home[p], target)
            if r.random() < 0.012:  # a new laptop, from now on
                home[p] = r.choice(computers)
            if r.random() < 0.015:  # one session at a colleague's desk or in a meeting room
                desk, t = r.choice(computers), work_time(day)
                for _ in range(r.randrange(1, 5)):
                    t += r.uniform(5, 1500)
                    add(t, p, desk, r.choice(common + team[p]))
            if r.random() < 0.008:  # joins another project
                team[p] = team[p] + r.sample(servers[7:], 2)
        for p in admins:  # administrators reach many computers, often in bursts and from shared jump servers
            if r.random() < 0.6:
                t, source = work_time(day), r.choice([home[p], r.choice(jump)])
                for _ in range(r.choice([2, 5, 12, 30])):
                    t += r.expovariate(1 / r.choice([10, 120]))
                    add(t, p, source, r.choice(computers + servers), ntlm=0.25, fail=0.05)
        if r.random() < 0.15:  # a new server that a whole team starts to use
            new, t = f"NEW{day}", work_time(day)
            for p in r.sample(people, 25):
                add(t + r.uniform(0, 20000), p, home[p], new)
        if r.random() < 0.3:  # a shared training room or kiosk
            kiosk = r.choice(computers)
            for p in r.sample(people, r.randrange(3, 9)):
                add(work_time(day), p, kiosk, r.choice(common))

    for n in range(attacks):
        day = r.randrange(2, days)
        start, incident = day * DAY + r.uniform(0, 0.9) * DAY, f"stolen-accounts-{n}"
        foothold = r.choice(computers)
        victims = r.sample(people, r.choice([1, 2, 3, 5, 8, 14]))
        pace, ntlm, t = r.choice([5, 60, 600, 3600]), r.choice([0.2, 0.85, 0.95]), start
        for p in victims:
            for _ in range(r.choice([1, 1, 2, 4, 8])):
                target = r.choice(computers + servers) if r.random() < 0.85 else r.choice(team[p])
                add(t, p, foothold, target, incident, ntlm=ntlm, fail=0.06)
                t += r.expovariate(1 / pace)
    rows.sort(key=lambda x: x[0])
    return [x for x in rows if x[0] < days * DAY]
