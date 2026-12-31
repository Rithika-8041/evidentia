"""Feature extraction for the ML detector. Only observable event fields are used: no IDs, names, raw
addresses or labels. That is what makes a model trained on one organisation usable on another log."""
from __future__ import annotations

import numpy as np

from app.detection.context import Timeline

# name -> text used in explanations
FEATURES = {
    "is_login": "event is a login",
    "is_failure": "event failed",
    "is_denied": "access was denied",
    "is_download": "event is a download",
    "sensitive": "sensitive resource",
    "after_hours": "outside business hours",
    "weekend": "weekend",
    "history_ok": "account has enough history",
    "ip_new": "address is new for this account",
    "host_new": "device is new for this account",
    "host_missing": "device is not recorded",
    "resource_new": "resource is new for this account",
    "shared_ip": "address is a shared office gateway",
    "user_events_30m": "events by this account within 30 min",
    "user_failures_15m": "failed logins for this account within 15 min",
    "user_failures_60m": "failed logins for this account within 60 min",
    "ip_failures_30m": "failed logins from this address within 30 min",
    "ip_accounts_60m": "accounts tried from this address within 60 min",
    "failures_before_15m": "failed logins just before this event",
    "user_denials_30m": "access denials for this account within 30 min",
    "denied_resources_30m": "different resources denied within 30 min",
    "sensitive_60m": "sensitive accesses by this account within 60 min",
    "new_ip_session": "account recently active from a new address",
    "new_host_session": "account recently active from a new device",
}
NAMES = list(FEATURES)
# Yes/no features need different wording when the answer is "no".
ABSENT = {
    "is_login": "event is not a login", "is_failure": "event did not fail", "is_denied": "access was not denied",
    "is_download": "event is not a download", "sensitive": "resource is not sensitive", "after_hours": "within business hours",
    "weekend": "weekday", "history_ok": "account has little history", "ip_new": "address is known for this account",
    "host_new": "device is not flagged as new", "host_missing": "device is recorded", "resource_new": "resource is known for this account",
    "shared_ip": "address is not a shared office gateway", "new_ip_session": "no recent new address", "new_host_session": "no recent new device",
}


def phrase(name: str, value: float) -> str:
    if name in ABSENT:
        return FEATURES[name] if value else ABSENT[name]
    return f"{FEATURES[name]} = {value:g}"


def extract(timeline: Timeline) -> np.ndarray:
    ev, ctx, w = timeline.events, timeline.context, timeline.window
    out = np.zeros((len(ev), len(NAMES)))
    for i, (e, c) in enumerate(zip(ev, ctx)):
        t, u, ip = e.timestamp, e.username, e.source_ip
        denied = w("user_denied", u, t, 30, 30)
        same_source = [j for j in w("user", u, t, 60, 60) if ev[j].source_ip == ip]  # same person, same session source
        out[i] = (
            e.event_type == "login", e.status == "failure", e.status == "denied", e.event_type == "file_download",
            c.sensitive, c.after_hours, c.weekend, c.history_ok, c.ip_new, c.host_new, e.host is None, c.resource_new,
            c.shared_ip,
            len(w("user", u, t, 30, 30)), len(w("user_fail", u, t, 15, 15)), len(w("user_fail", u, t, 60, 60)),
            # A shared gateway carries everybody's typos, so its failure count is not evidence about this event.
            0 if c.shared_ip else len(w("ip_fail", ip, t, 30, 30)),
            0 if c.shared_ip else len({ev[j].username for j in w("ip", ip, t, 60, 60)}),
            len(w("user_fail", u, t, 15)), len(denied), len({ev[j].resource for j in denied}),
            len(w("user_sensitive", u, t, 60, 60)),
            any(ctx[j].ip_new for j in same_source), any(ctx[j].host_new for j in same_source))
    return out
