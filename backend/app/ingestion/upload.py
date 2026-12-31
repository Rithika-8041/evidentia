"""File validation and persistence of datasets."""
import hashlib
import re
from dataclasses import dataclass
from pathlib import PurePath

from fastapi import UploadFile
from sqlalchemy import insert
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database.models import Dataset, Event, FlowLabel, FlowRecord, GroundTruth, RawRecord
from app.flows import adapters
from app.ingestion.csv_parser import ParseError, parse_csv
from app.ingestion.json_parser import parse_json
from app.ingestion.syslog_parser import parse_login_log
from app.normalisation.event_schema import SchemaError, normalise_rows


EXTENSIONS = (".csv", ".json", ".jsonl", ".log", ".txt")


def safe_filename(name: str | None) -> str:
    base = PurePath((name or "upload").replace("\\", "/")).name
    return re.sub(r"[^A-Za-z0-9._ -]", "_", base)[:200] or "upload"


async def read_upload(file: UploadFile) -> tuple[str, bytes]:
    """Read in chunks and stop as soon as the size limit is crossed."""
    limit = get_settings().max_upload_mb * 1024 * 1024
    name = safe_filename(file.filename)
    if not name.lower().endswith(EXTENSIONS):
        raise ParseError("This file type is not supported. Use .csv, .json, .jsonl, .log or .txt.")
    chunks, size = [], 0
    while chunk := await file.read(1024 * 1024):
        size += len(chunk)
        if size > limit:
            raise ParseError(f"The file is larger than the {get_settings().max_upload_mb} MB limit.")
        chunks.append(chunk)
    content = b"".join(chunks)
    if not content.strip():
        raise ParseError("The file is empty.")
    if b"\0" in content[:8192]:
        raise ParseError("The file looks binary, not like CSV or JSON text.")
    return name, content


def decode(content: bytes) -> str:
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return content.decode("cp1252", errors="replace").replace("\0", "")  # CIC-IDS2017 files use cp1252 dashes


@dataclass
class ParsedFile:
    name: str
    sha256: str
    size: int
    rows: list[dict]
    adapter: "adapters.FlowAdapter | None" = None  # set for network-flow files
    is_text_log: bool = False


def parse_file(name: str, content: bytes) -> ParsedFile:
    limit, text, lower = get_settings().max_rows, decode(content).replace("\0", ""), name.lower()
    out = ParsedFile(name, hashlib.sha256(content).hexdigest(), len(content), [])
    if lower.endswith(".csv"):
        out.rows = parse_csv(text, limit, adapters.headerless_header(text))
    elif lower.endswith((".json", ".jsonl")):
        out.rows = parse_json(text, limit)
    else:
        out.rows, out.is_text_log = parse_login_log(text, limit), True
    if not out.is_text_log:
        out.adapter = adapters.detect(list(out.rows[0]))
    return out


def ingest_file(db: Session, name: str, content: bytes, actor: str, title: str | None = None) -> Dataset:
    parsed = parse_file(name, content)
    if parsed.adapter:
        return store_flows(db, parsed.rows, parsed.adapter, file_meta(parsed, actor, title))
    return store_files(db, [parsed], actor, title)[0]


def file_meta(f: ParsedFile, actor: str, title: str | None = None) -> dict:
    return dict(name=(title or f.name)[:200], source="upload", filename=f.name, size_bytes=f.size, sha256=f.sha256, created_by=actor)


def store_files(db: Session, files: list[ParsedFile], actor: str, title: str | None = None) -> tuple[Dataset, dict[str, str]]:
    """Store several event files as one dataset. Returns it with {file name: problem} for files that could not be used."""
    items, qualities, listing, problems = [], [], [], {}
    seen, used_ids, row = {}, set(), 1
    for f in files:
        if row - 1 + len(f.rows) > get_settings().max_rows:
            problems[f.name] = f"Together, the files have more than {get_settings().max_rows:,} rows."
            continue
        try:
            part, quality = normalise_rows(f.rows, get_settings().max_field_length, row, seen, used_ids)
        except SchemaError as exc:
            problems[f.name] = str(exc)
            continue
        if f.is_text_log:  # the original is the line itself, not the fields read from it
            for item, source in zip(part, f.rows):
                item.raw = {"line_number": source["_line"], "line": source["_text"]}
        listing.append({"name": f.name, "sha256": f.sha256, "first_row": row, "rows": len(f.rows), "events": sum(1 for i in part if i.event)})
        items += part
        qualities.append(quality)
        row += len(f.rows)
    if not items:
        raise ParseError(" ".join(f"{n}: {p}" if len(files) > 1 else p for n, p in problems.items()))
    first = next(f for f in files if f.name not in problems)
    quality = qualities[0] | {
        "files": listing, "withheld_label_columns": sorted({c for q in qualities for c in q["withheld_label_columns"]}),
        "missing_values": {k: sum(q["missing_values"].get(k, 0) for q in qualities) for k in {k for q in qualities for k in q["missing_values"]}},
        "events_with_notes": sum(q["events_with_notes"] for q in qualities),
        "rejected_examples": [e for q in qualities for e in q["rejected_examples"]][:20]}
    meta = file_meta(first, actor, title)
    if len(listing) > 1:
        meta |= dict(name=(title or f"{first.name} and {len(listing) - 1} more")[:200], filename=f"{len(listing)} files", sha256=None,
                     size_bytes=sum(f.size for f in files if f.name not in problems))
    return _store_items(db, items, quality, meta, {}), problems


def locate(dataset: Dataset, row_number: int) -> tuple[str, str | None, int]:
    """(file name, file hash, row within that file) for a row of a dataset that may span several files."""
    for f in dataset.quality.get("files", []):
        if f["first_row"] <= row_number < f["first_row"] + f["rows"]:
            return f["name"], f["sha256"], row_number - f["first_row"] + 1
    return dataset.filename or "generated", dataset.sha256, row_number


def _store_raw(db: Session, dataset_id: int, items: list[tuple[int, dict, str, str | None]]) -> list[int]:
    stmt = insert(RawRecord).returning(RawRecord.id, sort_by_parameter_order=True)
    return list(db.scalars(stmt, [dict(dataset_id=dataset_id, row_number=n, content=c, outcome=o, reason=r)
                                  for n, c, o, r in items]))


def store_events(db: Session, rows: list[dict], meta: dict, params: dict | None = None) -> Dataset:
    items, quality = normalise_rows(rows, get_settings().max_field_length)
    return _store_items(db, items, quality, meta, params or {})


def _store_items(db: Session, items: list, quality: dict, meta: dict, params: dict) -> Dataset:
    good = [i for i in items if i.event]
    dataset = Dataset(kind="auth_events", raw_count=len(items), event_count=len(good), quality=quality,
                      duplicate_count=sum(i.outcome == "duplicate" for i in items),
                      rejected_count=sum(i.outcome == "rejected" for i in items),
                      has_ground_truth=any(i.truth for i in good), params=params, **meta)
    db.add(dataset)
    db.flush()
    raw_ids = _store_raw(db, dataset.id, [(i.row_number, i.raw, i.outcome, i.reason) for i in items])
    raw_by_row = dict(zip((i.row_number for i in items), raw_ids))
    event_ids = list(db.scalars(insert(Event).returning(Event.id, sort_by_parameter_order=True), [
        dict(dataset_id=dataset.id, raw_record_id=raw_by_row[i.row_number], normalisation_notes=i.notes, **i.event)
        for i in good]))
    truth = [dict(event_pk=pk, dataset_id=dataset.id, **i.truth) for pk, i in zip(event_ids, good) if i.truth]
    if truth:
        db.execute(insert(GroundTruth), truth)
    db.commit()
    return dataset


def store_flows(db: Session, rows: list[dict], adapter: "adapters.FlowAdapter", meta: dict) -> Dataset:
    result = adapter.convert(rows)
    good = [r for r in result.rows if r.outcome == "processed"]
    if not good:
        raise ParseError("No usable flow rows were found after cleaning.")
    dataset = Dataset(kind="network_flow", raw_count=len(rows), event_count=len(good), quality=result.quality,
                      duplicate_count=sum(r.outcome == "duplicate" for r in result.rows),
                      rejected_count=sum(r.outcome == "rejected" for r in result.rows),
                      has_ground_truth=any(r.label for r in good), params={"adapter": adapter.name}, **meta)
    db.add(dataset)
    db.flush()
    raw_ids = _store_raw(db, dataset.id, [(r.row_number, r.raw, r.outcome, r.reason) for r in result.rows])
    raw_by_row = dict(zip((r.row_number for r in result.rows), raw_ids))
    ids = list(db.scalars(insert(FlowRecord).returning(FlowRecord.id, sort_by_parameter_order=True), [
        dict(dataset_id=dataset.id, raw_record_id=raw_by_row[r.row_number], row_number=r.row_number, features=r.features)
        for r in good]))
    labels = [dict(flow_id=i, dataset_id=dataset.id, is_attack=r.label[0], category=r.label[1])
              for i, r in zip(ids, good) if r.label]
    if labels:
        db.execute(insert(FlowLabel), labels)
    db.commit()
    return dataset
