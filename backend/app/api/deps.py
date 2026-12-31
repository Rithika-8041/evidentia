from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.database.models import Dataset, Incident, Run


def get_dataset(db: Session, dataset_id: int, kind: str | None = None) -> Dataset:
    dataset = db.get(Dataset, dataset_id)
    if dataset is None:
        raise HTTPException(404, "Dataset not found.")
    if kind and dataset.kind != kind:
        raise HTTPException(409, "This is a network-flow dataset. The authentication engines can't process it; use flow analysis instead."
                            if dataset.kind == "network_flow" else "This is an authentication event log, not a network-flow dataset.")
    return dataset


def get_incident(db: Session, incident_pk: int) -> Incident:
    incident = db.get(Incident, incident_pk)
    if incident is None:
        raise HTTPException(404, "Incident not found.")
    return incident


def latest_run(db: Session, dataset_id: int, engine: str) -> Run | None:
    return db.query(Run).filter_by(dataset_id=dataset_id, engine=engine).order_by(Run.id.desc()).first()


def columns(obj, *skip: str) -> dict:
    return {c.key: getattr(obj, c.key) for c in obj.__table__.columns if c.key not in skip}
