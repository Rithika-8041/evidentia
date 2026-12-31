"""Health, settings, model information and the audit log."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.api.deps import columns
from app.config import get_settings
from app.database.models import AuditLog
from app.database.session import get_db
from app.detection import ml_detector
from app.detection.baseline import BaselineConfig
from app.detection.evidentia import EvidentiaConfig
from app.security.auth import PERMISSIONS, User, audit, require

router = APIRouter(tags=["system"])


@router.get("/health")
def health(db: Session = Depends(get_db)):
    db.execute(text("select 1"))
    return {"status": "ok"}


@router.get("/settings")
def settings(user: User = Depends(require("read"))):
    s = get_settings()
    return {"user": {"name": user.name, "role": user.role, "permissions": sorted(PERMISSIONS[user.role])}, "auth_mode": s.auth_mode,
            "limits": {"max_upload_mb": s.max_upload_mb, "max_rows": s.max_rows},
            "assistant": {"provider": s.llm_provider, "model": s.llm_model or None, "adapter": bool(s.llm_adapter_path)},
            "defaults": {"baseline": BaselineConfig().model_dump(), "evidentia": EvidentiaConfig().model_dump()}}


@router.get("/model")
def model(_: User = Depends(require("read"))):
    return ml_detector.model_info()


@router.post("/model/retrain")
def retrain(db: Session = Depends(get_db), user: User = Depends(require("train"))):
    info = ml_detector.retrain()["info"]
    audit(db, user, "model.retrain", None, selected=info["selected"])
    return info


@router.get("/audit")
def audit_log(limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db), _: User = Depends(require("audit"))):
    return [columns(a) for a in db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit))]
