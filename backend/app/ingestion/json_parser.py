"""JSON parsing: an array of objects, {"events": [...]}, or one object per line (JSONL)."""
import json

from app.ingestion.csv_parser import ParseError


def parse_json(text: str, max_rows: int) -> list[dict]:
    text = text.lstrip("\ufeff").strip()
    if not text:
        raise ParseError("The JSON file is empty.")
    try:
        data = json.loads(text)
    except RecursionError as exc:
        raise ParseError("The JSON file is nested too deeply.") from exc
    except json.JSONDecodeError as first:
        try:
            data = [json.loads(line) for line in text.splitlines() if line.strip()]
        except (json.JSONDecodeError, RecursionError):
            raise ParseError(f"The file is not valid JSON: {first.msg} at line {first.lineno}, column {first.colno}.") from first
    if isinstance(data, dict):
        data = next((data[k] for k in ("events", "records", "logs", "data") if isinstance(data.get(k), list)), [data])
    if not isinstance(data, list) or not data:
        raise ParseError("Expected a non-empty JSON array of event objects.")
    if len(data) > max_rows:
        raise ParseError(f"The file has more than {max_rows:,} records. Split or sample it first.")
    for i, row in enumerate(data, start=1):
        if not isinstance(row, dict):
            raise ParseError(f"Record {i} is not a JSON object.")
        if any(isinstance(v, (dict, list)) for v in row.values()):
            data[i - 1] = {k: json.dumps(v) if isinstance(v, (dict, list)) else v for k, v in row.items()}
    # PostgreSQL text cannot hold NUL characters.
    if "\\u0000" in text:
        data = [{k.replace("\0", ""): v.replace("\0", "") if isinstance(v, str) else v for k, v in r.items()} for r in data]
    return data
