"""Adapters for public network-flow datasets.

Both map onto the same small set of flow features, but each dataset is still modelled on its own:
the tools that exported them (CICFlowMeter vs Argus/Bro) define durations and byte counts differently.
Flow data never reaches the authentication engines.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

from app.normalisation.event_schema import slug

# Feature -> meaning. Addresses, ports used as identifiers, timestamps and row IDs are left out on purpose:
# in both datasets attacks come from a few fixed machines, so a model would memorise them.
FLOW_FEATURES = ["duration_s", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes", "packets_per_s",
                 "bytes_per_s", "fwd_mean_size", "bwd_mean_size", "dst_port_wellknown"]


@dataclass
class FlowRow:
    row_number: int
    raw: dict
    features: dict | None = None
    label: tuple[bool, str] | None = None
    outcome: str = "processed"
    reason: str | None = None


@dataclass
class FlowResult:
    rows: list[FlowRow]
    quality: dict = field(default_factory=dict)


def number(value) -> float | None:
    try:
        result = float(value)
    except (TypeError, ValueError):
        return None
    return result if math.isfinite(result) else None  # CIC-IDS2017 contains "Infinity" and "NaN" rates


class FlowAdapter:
    name = ""
    signature: set[str] = set()  # slugged columns that identify the format
    columns: dict[str, str] = {}  # canonical -> slugged original column
    label_column = "label"
    category_column: str | None = None
    duration_scale = 1.0
    benign = {"benign", "0", "normal", ""}

    @classmethod
    def matches(cls, columns: set[str]) -> bool:
        return cls.signature <= columns

    def features(self, row: dict) -> dict | None:
        v = {k: number(row.get(c)) for k, c in self.columns.items()}
        core = ["duration", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes"]
        if any(v.get(k) is None or v[k] < 0 for k in core):
            return None
        duration = v["duration"] * self.duration_scale
        packets, size = v["fwd_packets"] + v["bwd_packets"], v["fwd_bytes"] + v["bwd_bytes"]
        # Rates are recomputed here, so the source's Infinity values for zero-length flows never enter the model.
        safe = max(duration, 1e-6)
        port = v.get("dst_port")
        return dict(duration_s=duration, fwd_packets=v["fwd_packets"], bwd_packets=v["bwd_packets"],
                    fwd_bytes=v["fwd_bytes"], bwd_bytes=v["bwd_bytes"],
                    packets_per_s=packets / safe if duration > 0 else 0.0,
                    bytes_per_s=size / safe if duration > 0 else 0.0,
                    fwd_mean_size=v["fwd_bytes"] / max(v["fwd_packets"], 1),
                    bwd_mean_size=v["bwd_bytes"] / max(v["bwd_packets"], 1),
                    dst_port_wellknown=-1.0 if port is None else float(port < 1024))

    def convert(self, rows: list[dict]) -> FlowResult:
        hidden = {self.label_column, self.category_column}
        out, seen = [], {}
        for n, original in enumerate(rows, start=1):
            row = {slug(k): v for k, v in original.items()}
            item = FlowRow(n, {k: v for k, v in original.items() if slug(k) not in hidden})
            out.append(item)
            features = self.features(row)
            if features is None:
                item.outcome, item.reason = "rejected", "missing, negative or non-numeric core flow values"
                continue
            raw_label = str(row.get(self.label_column) or "").strip()
            category = str(row.get(self.category_column) or "").strip() if self.category_column else raw_label
            if self.label_column in row:
                attack = slug(raw_label) not in self.benign
                item.label = (attack, (category or ("attack" if attack else "benign"))[:80])
            # Exact duplicates would otherwise land in both the training and the test split.
            fingerprint = (tuple(features.values()), item.label)
            if fingerprint in seen:
                item.outcome, item.reason = "duplicate", f"same features and label as row {seen[fingerprint]}"
                continue
            seen[fingerprint] = n
            item.features = features
        return FlowResult(out, {
            "adapter": self.name, "column_mapping": {**self.columns}, "features": FLOW_FEATURES,
            "withheld_label_columns": sorted(c for c in hidden if c),
            "rejected_examples": [{"row": r.row_number, "reason": r.reason} for r in out if r.outcome == "rejected"][:20]})


class CicIds2017(FlowAdapter):
    name = "CIC-IDS2017"
    signature = {"flow_duration", "total_fwd_packets", "total_backward_packets"}
    columns = {"duration": "flow_duration", "fwd_packets": "total_fwd_packets", "bwd_packets": "total_backward_packets",
               "fwd_bytes": "total_length_of_fwd_packets", "bwd_bytes": "total_length_of_bwd_packets",
               "dst_port": "destination_port"}
    duration_scale = 1e-6  # CICFlowMeter reports microseconds


class UnswNb15(FlowAdapter):
    name = "UNSW-NB15"
    signature = {"dur", "spkts", "dpkts", "sbytes", "dbytes"}
    columns = {"duration": "dur", "fwd_packets": "spkts", "bwd_packets": "dpkts", "fwd_bytes": "sbytes",
               "bwd_bytes": "dbytes", "dst_port": "dsport"}
    category_column = "attack_cat"


ADAPTERS: list[type[FlowAdapter]] = [CicIds2017, UnswNb15]

# The four raw UNSW-NB15 files ship without a header row; these are the 49 documented column names.
UNSW_RAW_COLUMNS = ("srcip sport dstip dsport proto state dur sbytes dbytes sttl dttl sloss dloss service sload dload "
                    "spkts dpkts swin dwin stcpb dtcpb smeansz dmeansz trans_depth res_bdy_len sjit djit stime ltime "
                    "sintpkt dintpkt tcprtt synack ackdat is_sm_ips_ports ct_state_ttl ct_flw_http_mthd is_ftp_login "
                    "ct_ftp_cmd ct_srv_src ct_srv_dst ct_dst_ltm ct_src_ltm ct_src_dport_ltm ct_dst_sport_ltm "
                    "ct_dst_src_ltm attack_cat label").split()


def headerless_header(text: str) -> list[str] | None:
    """Return the UNSW column names when the first line is raw UNSW data rather than a header."""
    first = text.split("\n", 1)[0].strip().split(",")
    if len(first) == len(UNSW_RAW_COLUMNS) and first[0].count(".") == 3 and first[-1].strip() in {"0", "1"}:
        return list(UNSW_RAW_COLUMNS)
    return None


def detect(columns: list[str]) -> FlowAdapter | None:
    slugs = {slug(c) for c in columns}
    return next((a() for a in ADAPTERS if a.matches(slugs)), None)
