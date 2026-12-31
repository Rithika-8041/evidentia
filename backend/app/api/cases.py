"""Simple reports: upload files, get one report."""
from typing import Literal

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.cases.case_pdf import case_json, case_pdf
from app.cases.case_service import create_case, create_sample_case, summary_line
from app.database.models import Case
from app.database.session import get_db
from app.ingestion.csv_parser import ParseError
from app.ingestion.upload import read_upload, safe_filename
from app.security.auth import User, audit, require

router = APIRouter(prefix="/cases", tags=["simple reports"])
MAX_FILES = 10


def _get(db: Session, case_id: int) -> Case:
    if (case := db.get(Case, case_id)) is None:
        raise HTTPException(404, "This report does not exist.")
    return case


@router.post("", status_code=201)
async def create(files: list[UploadFile] = File(...), db: Session = Depends(get_db), user: User = Depends(require("write"))):
    if len(files) > MAX_FILES:
        raise HTTPException(422, f"Upload at most {MAX_FILES} files at a time.")
    uploads, unreadable, names = [], [], set()
    for f in files:
        try:
            name, content = await read_upload(f)
            stem, dot, ending = name.rpartition(".")
            n = 2
            while name in names:  # two folders can both contain an auth.log
                name, n = f"{stem} ({n}){dot}{ending}", n + 1
            names.add(name)
            uploads.append((name, content))
        except ParseError as exc:
            unreadable.append({"name": safe_filename(f.filename), "used": False, "message": str(exc)})
    try:
        case = await run_in_threadpool(create_case, db, uploads, unreadable, user.name)
    except ParseError as exc:
        db.rollback()
        raise HTTPException(422, str(exc)) from exc
    await run_in_threadpool(audit, db, user, "case.create", f"case:{case.id}", files=sorted(names))
    return {"id": case.id}


@router.post("/sample", status_code=201)
def sample(db: Session = Depends(get_db), user: User = Depends(require("write"))):
    case = create_sample_case(db, user.name)
    audit(db, user, "case.create_sample", f"case:{case.id}")
    return {"id": case.id}


@router.get("")
def listing(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return [{"id": c.id, "name": c.name, "created_at": c.created_at, "created_by": c.created_by, "summary": summary_line(c.content),
             "severities": c.content["severities"]} for c in db.scalars(select(Case).order_by(Case.id.desc()).limit(100))]


@router.get("/{case_id}")
def detail(case_id: int, db: Session = Depends(get_db), _: User = Depends(require("read_raw"))):
    c = _get(db, case_id)
    return {"id": c.id, "name": c.name, "created_at": c.created_at, "created_by": c.created_by, "summary": summary_line(c.content),
            "has_details": c.dataset_id is not None, **c.content}


@router.get("/{case_id}/download")
def download(case_id: int, format: Literal["pdf", "json"] = Query("pdf"), db: Session = Depends(get_db), user: User = Depends(require("read_raw"))):
    c = _get(db, case_id)
    render = case_pdf if format == "pdf" else case_json
    audit(db, user, "case.download", f"case:{c.id}", format=format)
    return Response(render(c.name, c.created_at, c.created_by, c.content), media_type=f"application/{format}",
                    headers={"Content-Disposition": f'attachment; filename="evidentia-report-{c.id}.{format}"'})


@router.delete("/{case_id}", status_code=204)
def remove(case_id: int, db: Session = Depends(get_db), user: User = Depends(require("delete"))):
    db.delete(_get(db, case_id))
    db.commit()
    audit(db, user, "case.delete", f"case:{case_id}")
