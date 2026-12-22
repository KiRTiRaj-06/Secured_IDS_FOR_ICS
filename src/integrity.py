"""Bounded, out-of-order correlation for the software plant."""
import json
import os
from collections import OrderedDict
from pathlib import Path

from .measurement import sample_epoch, quality
from .training_assets import ASSET_BY_ID, asset_id, stage_key


def historian(event):
    folder = Path(os.getenv("FLOW_DIRECTORY", "output/flow/live"))
    stage = stage_key("L3-historian-commit", event)
    if not event.get("trace_id"):
        return None
    try:
        with (folder / (stage + ".jsonl")).open("rb") as stream:
            stream.seek(0, 2)
            stream.seek(max(0, stream.tell() - 65536))
            lines = stream.read(65536).splitlines()
    except OSError:
        return None
    for line in reversed(lines):
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if (isinstance(row, dict) and row.get("stage") == stage
                and all(row.get(k) == event.get(k) for k in
                        ("trace_id", "asset_id", "point", "process_session", "process_sequence", "sample_time"))
                and type(row.get("value")) in (int, float) and -1e9 <= row["value"] <= 1e9):
            return row
    return None


def identity(event):
    sequence = event.get("process_sequence") if event["source"] == "dnp3-outstation" else event["sequence"]
    return asset_id(event), event["point"], event.get("process_session"), sequence


class Integrity:
    def __init__(self, emit, record):
        self.emit = emit
        self.record = record
        self.refs = {asset: OrderedDict() for asset in ASSET_BY_ID}
        self.pending = []
        self.latest = {}
        self.evicted = 0

    def observe(self, event, now):
        asset = asset_id(event)
        if event["source"] == "process-simulator":
            cache = self.refs[asset]
            cache.setdefault(identity(event), event)
            if len(cache) > 60:
                cache.popitem(last=False)
        elif event["source"] == "dnp3-outstation":
            status = dict(trace_id=event.get("trace_id"), sample_time=event.get("sample_time"),
                          reference="pending", historian="pending")
            self.latest[asset] = status
            if len(self.pending) >= 128:
                _, old_event, old = self.pending.pop(0)
                self.evicted += 1
                for stage in ("reference", "historian"):
                    if old[stage] == "pending":
                        old[stage] = "unavailable"
                self.record(old_event, old)
            self.pending.append((now, event, status))

    def sweep(self, now):
        keep = []
        for started, event, status in self.pending:
            for stage in ("reference", "historian"):
                if status[stage] != "pending":
                    continue
                if stage == "reference":
                    ref = self.refs[asset_id(event)].get(identity(event))
                    if ref and abs(sample_epoch(ref) - sample_epoch(event)) > 0.01:
                        status[stage] = "time conflict"
                        continue
                else:
                    ref = historian(event)
                if ref is None:
                    if now - started >= 5:
                        status[stage] = "unavailable"
                    continue
                difference = abs(event["value"] - ref["value"])
                status[stage] = "matched" if difference <= 0.05 else "mismatch"
                if status[stage] == "mismatch":
                    self.emit(event, "OT-INTEGRITY-001", "high", "same observation has conflicting values",
                              stage=stage, expected=ref["value"], observed=event["value"],
                              reference_trace=ref.get("trace_id"), tolerance=0.05,
                              sample_age_seconds=quality(event)["sample_age_seconds"])
            if "pending" in (status["reference"], status["historian"]):
                keep.append((started, event, status))
            else:
                self.record(event, status)
        self.pending = keep
