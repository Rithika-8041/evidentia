"""Create the files in samples/. The two *_format files are fabricated rows in the public datasets' column
layout, for testing the adapters. They are NOT extracts of CIC-IDS2017 or UNSW-NB15."""
import csv
import json
import random
from pathlib import Path

from app.synthetic.generator import GeneratorParams, generate

OUT = Path(__file__).resolve().parents[2] / "samples"


def write_csv(name, rows):
    with open(OUT / name, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def flows(rng, n=600):
    """Benign: varied sessions. Attack: floods and scans, with enough overlap that classification is not trivial."""
    for _ in range(n):
        kind = rng.choices(["benign", "flood", "scan"], [70, 18, 12])[0]
        if kind == "flood":
            yield kind, rng.lognormvariate(0, 1.2), rng.randint(3, 60), rng.randint(0, 12), rng.randint(40, 500), rng.randint(0, 900), 80
        elif kind == "scan":
            yield kind, rng.lognormvariate(-6, 2), rng.randint(1, 3), rng.randint(0, 1), rng.randint(0, 60), rng.randint(0, 6), rng.randint(1, 9000)
        else:
            yield kind, rng.lognormvariate(-1, 2), rng.randint(1, 40), rng.randint(1, 50), rng.randint(30, 600), rng.randint(40, 1300), rng.choice([53, 80, 443, 443, 8080, 50123])


def main():
    OUT.mkdir(exist_ok=True)
    write_csv("auth_events_labelled.csv", generate(GeneratorParams(events=1000, seed=7)))
    hidden = {"label", "scenario_type", "scenario_id"}
    (OUT / "auth_events_unlabelled.json").write_text(json.dumps(
        {"events": [{k: v for k, v in r.items() if k not in hidden} for r in generate(GeneratorParams(events=500, seed=8))]}, indent=1))

    messy = [{"Time": r["timestamp"], "User": r["username"], "IP": r["source_ip"], "Action": {"login": "Logon"}.get(r["event_type"], r["event_type"]),
              "Object": r["resource"], "Result": {"success": "OK", "failure": "FAILED", "denied": "Forbidden"}[r["status"]], "Computer": r["host"] or "N/A"}
             for r in generate(GeneratorParams(events=300, seed=9))]
    messy[5]["Time"], messy[9]["IP"], messy[14]["Time"] = "not a date", "999.1.1.1", ""
    messy.insert(20, dict(messy[19]))
    write_csv("auth_events_messy.csv", messy)

    rng = random.Random(3)
    cic, unsw = [], []
    for i, (kind, dur, fp, bp, fs, bs, port) in enumerate(flows(rng)):
        micro = int(dur * 1e6)
        cic.append({" Destination Port": port, " Flow Duration": micro, " Total Fwd Packets": fp, " Total Backward Packets": bp,
                    "Total Length of Fwd Packets": fp * fs, " Total Length of Bwd Packets": bp * bs,
                    "Flow Bytes/s": "Infinity" if micro == 0 else (fp * fs + bp * bs) / micro * 1e6,
                    " Label": {"benign": "BENIGN", "flood": "DoS Hulk", "scan": "PortScan"}[kind]})
    for i, (kind, dur, fp, bp, fs, bs, port) in enumerate(flows(rng)):
        unsw.append({"id": i + 1, "dur": round(dur, 6), "proto": "tcp", "service": "-", "state": "FIN", "spkts": fp, "dpkts": bp, "sbytes": fp * fs, "dbytes": bp * bs,
                     "attack_cat": {"benign": "Normal", "flood": "DoS", "scan": "Reconnaissance"}[kind], "label": int(kind != "benign")})
    write_csv("cic_ids2017_format.csv", cic)
    write_csv("unsw_nb15_format.csv", unsw)


if __name__ == "__main__":
    main()
