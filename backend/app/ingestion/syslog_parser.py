"""Linux login logs: /var/log/auth.log, /var/log/secure, or `journalctl` output saved as text.

Reads SSH logins and sudo commands. Other lines are skipped, because they say nothing about who did what.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from app.ingestion.csv_parser import ParseError

HEAD = re.compile(r"^(?P<time>[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+"
                  r"(?P<host>\S+)\s+(?P<program>[\w./-]+)(?:\[\d+\])?:\s*(?P<message>.*)$")
SSH = re.compile(r"(?P<result>Failed|Accepted) (?P<method>\S+) for (?:invalid user )?(?P<user>\S*) from (?P<ip>\S+)")
REPEATED = re.compile(r"message repeated (\d+) times: \[ ?(.*?)\]")
SUDO = re.compile(r"^\s*(?P<user>\S+) : (?P<denied>command not allowed ; |user NOT in sudoers ; )?.*COMMAND=(?P<command>.+)$")
MAX_REPEAT = 500  # one line may stand for many attempts, but must not be able to create millions of events


def _time(text: str, now: datetime) -> str:
    if text[0].isdigit():
        return text
    # Classic syslog has no year. Take the latest year that does not put the entry in the future.
    parsed = datetime.strptime(f"{now.year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    if parsed > now + timedelta(days=1):
        parsed = parsed.replace(year=now.year - 1)
    return parsed.isoformat()


def parse_login_log(text: str, max_rows: int, now: datetime | None = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    rows: list[dict] = []
    for number, line in enumerate(text.splitlines(), start=1):
        head = HEAD.match(line)
        if not head:
            continue
        message, repeat = head["message"], 1
        if again := REPEATED.search(message):
            message, repeat = again[2], min(int(again[1]), MAX_REPEAT)
        found = None
        if head["program"].startswith("sshd") and (m := SSH.search(message)):
            found = dict(username=m["user"], source_ip=m["ip"], event_type="login", resource="SSH",
                         status="success" if m["result"] == "Accepted" else "failure")
        elif head["program"] == "sudo" and (m := SUDO.match(message)):
            found = dict(username=m["user"], source_ip=None, event_type="file_access", resource=f"sudo {m['command']}",
                         status="denied" if m["denied"] else "success")
        if found is None:
            continue
        try:
            when = _time(head["time"], now)
        except ValueError:  # for example "Feb 30"
            continue
        for k in range(repeat):
            # Several attempts can share one second. The line number keeps them apart.
            rows.append({"event_id": f"LINE-{number}" + (f"-{k + 1}" if repeat > 1 else ""), "timestamp": when, "host": head["host"], **found,
                         "_line": number, "_text": line[:2000]})
        if len(rows) > max_rows:
            raise ParseError(f"The file has more than {max_rows:,} login events. Split it first.")
    if not rows:
        raise ParseError("No SSH logins or sudo commands were found. Text files must be Linux login logs, such as /var/log/auth.log. "
                         "For other logs, export them as CSV or JSON.")
    return rows
