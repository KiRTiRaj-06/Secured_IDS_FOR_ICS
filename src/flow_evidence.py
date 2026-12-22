"""Record application observations; these receipts are not packet captures."""
import json
import os
import threading
from .alert_store import append_bounded
from .training_assets import ASSET_BY_ID, asset_id, stage_key
from datetime import datetime, timezone
from pathlib import Path


receipt_lock = threading.Lock()


def receipt(stage, event):
    if not event.get("trace_id"):
        return
    if asset_id(event) not in ASSET_BY_ID:
        return
    stage = stage_key(stage, event)
    path = Path(os.getenv("FLOW_DIRECTORY", "/var/log/ics-ids/flow")) / f"{stage}.jsonl"
    row = {"observed_at": datetime.now(timezone.utc).isoformat(), "stage": stage,
           **{key: event.get(key) for key in ("trace_id", "source", "value", "sequence", "process_sequence",
               "process_session", "timestamp", "sample_time", "run_id", "attack_run_id", "asset_id", "point")}}
    line = json.dumps(row, separators=(",", ":")).encode() + b"\n"
    with receipt_lock:
        append_bounded(path, line, 8 * 1024**2)


def latest_receipts():
    result = {}
    for path in Path(os.getenv("FLOW_DIRECTORY", "/var/log/ics-ids/flow")).glob("*.jsonl"):
        try:
            with path.open("rb") as stream:
                stream.seek(0, 2)
                stream.seek(max(0, stream.tell() - 16384))
                lines = stream.read(16384).splitlines()
        except OSError:
            continue
        for line in reversed(lines):
            try:
                row = json.loads(line)
                if isinstance(row, dict):
                    result[path.stem] = row
                    break
            except ValueError:
                continue
    return result


def correlated_receipts(trace_id=None):
    """Match the most recently observed publisher trace across bounded file tails."""
    stages = ('L3-mqtt-publish', 'L2-hmi-receive', 'L35-dmz-receive', 'L4-dashboard-api')
    folder = Path(os.getenv('FLOW_DIRECTORY', '/var/log/ics-ids/flow'))
    def tail(stage):
        try:
            with (folder / (stage + '.jsonl')).open('rb') as stream:
                stream.seek(0, 2)
                stream.seek(max(0, stream.tell() - 262144))
                rows = []
                for line in stream.read().splitlines():
                    try:
                        value = json.loads(line)
                        if isinstance(value, dict):
                            rows.append(value)
                    except (ValueError, UnicodeDecodeError):
                        continue
                return rows
        except FileNotFoundError:
            return []
    if trace_id is not None:
        matched = {}
        for stage in ('L3-historian-commit', *stages):
            matched[stage] = None
            for asset in ASSET_BY_ID:
                rows = tail(stage_key(stage, {'asset_id': asset}))
                row = next((r for r in reversed(rows) if r.get('trace_id') == trace_id), None)
                if row:
                    matched[stage] = row
                    break
        return {'trace_id': trace_id, 'stages': matched}
    publisher = tail(stages[0])
    if not publisher:
        return {'trace_id': None, 'stages': {}, 'note': 'Waiting for a publisher receipt'}
    origin = publisher[-1]
    trace_id = origin.get('trace_id')
    matched = {stages[0]: origin}
    for stage in ('L3-historian-commit', *stages[1:]):
        row = next((item for item in reversed(tail(stage)) if item.get('trace_id') == trace_id), None)
        matched[stage] = row
    return {'trace_id': trace_id, 'stages': matched,
            'note': 'Application receipts only; pending may mean the dashboard has not polled this trace yet.'}
