"""Common event schema and the normaliser that maps raw records onto it."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import pandas as pd


@dataclass(frozen=True, slots=True)
class EventRecord:
    """What a detection engine is allowed to see. There is deliberately no label field."""
    key: int
    event_id: str
    timestamp: datetime
    username: str | None
    source_ip: str | None
    destination_ip: str | None
    event_type: str
    resource: str | None
    status: str
    host: str | None


@dataclass
class NormalisedRow:
    row_number: int
    raw: dict
    event: dict | None = None
    outcome: str = "processed"
    reason: str | None = None
    notes: list[str] = field(default_factory=list)
    truth: dict | None = None


COLUMN_ALIASES = {
    "event_id": ["event_id", "eventid", "id", "record_id", "log_id"],
    "timestamp": ["timestamp", "time", "datetime", "date", "event_time", "@timestamp", "created_at"],
    "username": ["username", "user", "user_name", "account", "account_name", "userid", "user_id"],
    "source_ip": ["source_ip", "src_ip", "sourceip", "ip", "ip_address", "client_ip", "remote_addr"],
    "destination_ip": ["destination_ip", "dst_ip", "dest_ip", "destinationip", "server_ip"],
    "event_type": ["event_type", "eventtype", "type", "action", "event", "activity", "operation"],
    "resource": ["resource", "object", "file", "path", "target", "url", "resource_name"],
    "status": ["status", "result", "outcome", "event_status"],
    "host": ["host", "hostname", "device", "device_id", "computer", "workstation", "host_id"],
}
REQUIRED = ("timestamp", "event_type", "status")
REQUIRED_ANY = ("username", "source_ip")  # at least one, or nothing could ever be correlated

# Columns that would reveal the answer. They are moved to the ground_truth table and never shown to an engine.
LABEL_ALIASES = {
    "label": ["label", "ground_truth", "is_malicious", "is_attack", "malicious", "attack", "class"],
    "scenario_type": ["scenario_type", "scenario", "attack_cat", "attack_type"],
    "scenario_id": ["scenario_id", "incident_label", "true_incident_id"],
}

EVENT_TYPES = {
    "login": ["login", "logon", "signin", "authentication", "auth", "user_login", "authenticate"],
    "logout": ["logout", "logoff", "signout", "user_logout"],
    "file_access": ["file_access", "file_read", "read", "file_open", "open", "access", "resource_access"],
    "file_download": ["file_download", "download", "export"],
    "file_modify": ["file_modify", "file_write", "write", "delete", "file_delete", "modify"],
    "config_change": ["config_change", "configuration_change", "policy_change", "permission_change"],
}
STATUSES = {
    "success": ["success", "succeeded", "ok", "allowed", "accepted", "granted", "pass", "200", "true"],
    "failure": ["failure", "failed", "fail", "error", "invalid", "401", "false"],
    "denied": ["denied", "deny", "blocked", "forbidden", "unauthorized", "rejected", "403"],
}


def _invert(mapping: dict[str, list[str]]) -> dict[str, str]:
    return {alias: canonical for canonical, aliases in mapping.items() for alias in aliases}


_TYPE_LOOKUP, _STATUS_LOOKUP = _invert(EVENT_TYPES), _invert(STATUSES)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_MISSING = {"", "-", "na", "n/a", "nan", "none", "null", "unknown"}


class SchemaError(ValueError):
    """The file as a whole cannot be processed."""


def slug(value: str) -> str:
    return re.sub(r"[\s\-]+", "_", str(value).strip().lower())


def map_columns(columns: list[str]) -> tuple[dict[str, str], dict[str, str]]:
    """Return ({canonical: original}, {label field: original}). Raises when required columns are absent."""
    by_slug = {slug(c): c for c in columns}

    def match(aliases_by_field: dict[str, list[str]]) -> dict[str, str]:
        found = {}
        for name, aliases in aliases_by_field.items():
            hit = next((by_slug[a] for a in aliases if a in by_slug), None)
            if hit is not None:
                found[name] = hit
        return found

    mapping, labels = match(COLUMN_ALIASES), match(LABEL_ALIASES)
    missing = [c for c in REQUIRED if c not in mapping]
    if missing:
        raise SchemaError(f"Missing required column(s): {', '.join(missing)}. Found: {', '.join(map(str, columns))}.")
    if not any(c in mapping for c in REQUIRED_ANY):
        raise SchemaError("At least one of 'username' or 'source_ip' is required so that events can be correlated.")
    return mapping, labels


def clean(value, max_length: int) -> str | None:
    if value is None or isinstance(value, float) and pd.isna(value):
        return None
    text = _CONTROL.sub(" ", str(value)).strip()
    return None if text.lower() in _MISSING else text[:max_length]


def parse_timestamp(value: str) -> tuple[datetime, str | None]:
    """Parse ISO strings, common date formats and Unix epochs. Naive values are taken as UTC."""
    note = None
    if re.fullmatch(r"\d{10}(\.\d+)?|\d{13}", value):
        number = float(value)
        return datetime.fromtimestamp(number / 1000 if len(value) == 13 else number, timezone.utc), "timestamp read as Unix epoch"
    parsed = pd.to_datetime(value, errors="raise").to_pydatetime()
    if parsed.tzinfo is None:
        parsed, note = parsed.replace(tzinfo=timezone.utc), None
    parsed = parsed.astimezone(timezone.utc)
    if not datetime(1990, 1, 1, tzinfo=timezone.utc) <= parsed <= datetime.now(timezone.utc) + timedelta(days=366):
        raise ValueError("timestamp outside the plausible range")
    return parsed, note


def parse_ip(value: str | None, name: str, notes: list[str]) -> str | None:
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        notes.append(f"{name} '{value[:60]}' is not a valid IP address and was set to missing")
        return None


def _truth(raw: dict, labels: dict[str, str]) -> dict | None:
    if "label" not in labels:
        return None
    value = slug(raw.get(labels["label"], ""))
    if value in {"malicious", "1", "true", "attack", "suspicious", "yes"}:
        label = "malicious"
    elif value in {"benign_anomaly", "ambiguous"}:
        label = value
    elif value in {"normal", "benign", "0", "false", "no"}:
        label = "normal"
    else:
        return None
    return {"label": label,
            "scenario_type": clean(raw.get(labels.get("scenario_type")), 60),
            "scenario_id": clean(raw.get(labels.get("scenario_id")), 80)}


def normalise_rows(rows: list[dict], max_field_length: int = 512, start: int = 1, seen: dict | None = None,
                   used_ids: set[str] | None = None) -> tuple[list[NormalisedRow], dict]:
    """Normalise every row, keep the original, and report exactly what happened to each one.

    When several files form one dataset, `start`, `seen` and `used_ids` carry row numbers, duplicates and IDs across them.
    """
    columns = list(dict.fromkeys(k for row in rows for k in row))
    mapping, labels = map_columns(columns)
    label_columns = set(labels.values())
    out: list[NormalisedRow] = []
    seen_content: dict[tuple, int] = {} if seen is None else seen
    used_ids = set() if used_ids is None else used_ids
    missing_counts = {c: 0 for c in COLUMN_ALIASES}

    for number, row in enumerate(rows, start=start):
        # Label columns are withheld from the stored original so that analysts and the assistant stay blind.
        raw = {str(k): (None if isinstance(v, float) and pd.isna(v) else v)
               for k, v in row.items() if k not in label_columns}
        item = NormalisedRow(number, raw, truth=_truth(row, labels))
        out.append(item)
        value = {c: clean(row.get(mapping[c]), max_field_length) if c in mapping else None for c in COLUMN_ALIASES}
        for c, v in value.items():
            missing_counts[c] += v is None

        absent = [c for c in REQUIRED if value[c] is None]
        if absent:
            item.outcome, item.reason = "rejected", f"missing required value: {', '.join(absent)}"
            continue
        try:
            timestamp, note = parse_timestamp(value["timestamp"])
        except (ValueError, OverflowError, OSError):
            item.outcome, item.reason = "rejected", f"unreadable timestamp '{value['timestamp'][:60]}'"
            continue
        if note:
            item.notes.append(note)
        source_ip = parse_ip(value["source_ip"], "source_ip", item.notes)
        destination_ip = parse_ip(value["destination_ip"], "destination_ip", item.notes)
        username = value["username"].lower()[:128] if value["username"] else None
        if username is None and source_ip is None:
            item.outcome, item.reason = "rejected", "neither a username nor a valid source IP"
            continue

        event_type = _TYPE_LOOKUP.get(slug(value["event_type"]), slug(value["event_type"])[:64])
        if event_type not in EVENT_TYPES:
            item.notes.append(f"event type '{event_type}' is not a known type and was kept as is")
        status = _STATUS_LOOKUP.get(slug(value["status"]))
        if status is None:
            status = slug(value["status"])[:32]
            item.notes.append(f"status '{status}' is not a known status and was kept as is")
        host = value["host"][:128] if value["host"] else None
        content = (value["event_id"], timestamp, username, source_ip, destination_ip, event_type, value["resource"], status, host)
        if content in seen_content:
            item.outcome, item.reason = "duplicate", f"identical to row {seen_content[content]}"
            continue
        seen_content[content] = number

        event_id = (value["event_id"] or f"ROW-{number:06d}")[:80]
        if value["event_id"] is None:
            item.notes.append("no event ID supplied, generated from the row number")
        if event_id in used_ids:
            original, event_id = event_id, f"{event_id[:66]}-R{number}"
            item.notes.append(f"event ID '{original}' was already used by a different event, renamed")
        used_ids.add(event_id)
        for c in ("username", "source_ip", "host"):
            if value[c] is None:
                item.notes.append(f"{c} missing")
        item.event = dict(event_id=event_id, timestamp=timestamp, username=username, source_ip=source_ip,
                          destination_ip=destination_ip, event_type=event_type, resource=value["resource"],
                          status=status, host=host)

    rejected = [r for r in out if r.outcome == "rejected"]
    quality = {
        "column_mapping": mapping,
        "withheld_label_columns": sorted(label_columns),
        "missing_values": {c: n for c, n in missing_counts.items() if n},
        "events_with_notes": sum(1 for r in out if r.event and r.notes),
        "rejected_examples": [{"row": r.row_number, "reason": r.reason} for r in rejected[:20]],
        "timezone_policy": "Timestamps without an offset are treated as UTC. All others are converted to UTC.",
    }
    if len(rejected) == len(out):
        raise SchemaError(f"Every row was rejected. First reason: {rejected[0].reason}." if rejected else "The file has no rows.")
    return out, quality
