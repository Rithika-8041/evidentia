"""Export instruction data for fine-tuning the assistant.

    python -m scripts.export_finetune_data --out ../ml_lab/data

Uses incidents already stored in the database. Targets are the record-based answers, so a fine-tuned model
learns the format and the habit of citing events, not new facts. Whole datasets go to train or validation.
At least two analysed datasets are needed. Add human-written answers before drawing research conclusions.
"""
import argparse
import json
from pathlib import Path

from sqlalchemy import select

from app.assistant.assistant import SYSTEM, build_prompt
from app.database.models import Incident
from app.database.session import SessionLocal
from app.investigation.evidence_retrieval import retrieve
from app.investigation.explanation import SUGGESTED, answer


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="../ml_lab/data")
    p.add_argument("--limit", type=int, default=200, help="incidents per split")
    a = p.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    with SessionLocal() as db:
        datasets = list(db.scalars(select(Incident.dataset_id).distinct().order_by(Incident.dataset_id)))
        if len(datasets) < 2:
            raise SystemExit("Generate and analyse at least two datasets first, one of them for validation.")
        for split, ids in (("validation", datasets[-1:]), ("train", datasets[:-1])):
            n = 0
            with open(out / f"{split}.jsonl", "w") as f:
                for incident in db.scalars(select(Incident).where(Incident.dataset_id.in_(ids), ~Incident.suppressed).order_by(Incident.id).limit(a.limit)):
                    for q in SUGGESTED:
                        ev = retrieve(db, incident, q)
                        target = {k: v for k, v in answer(q, ev).items() if k != "intent"}
                        f.write(json.dumps({"messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": build_prompt(q, ev)},
                                                         {"role": "assistant", "content": json.dumps(target)}]}) + "\n")
                        n += 1
            print(f"{split}: {n} examples from dataset(s) {ids}")


if __name__ == "__main__":
    main()
