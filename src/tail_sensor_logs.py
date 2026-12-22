"""Follow a live Suricata EVE JSON log and append normalized IDS alerts.

The follower starts at the end of an existing log so enabling the live sensor
does not replay historic records into Wazuh. One signature is emitted per flow.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from time import sleep
import time
from typing import Any

from .alerting import append_alert
from .ingest_sensor_logs import alert_from_suricata


EVE_PATH = Path(os.getenv("SURICATA_EVE_PATH", "/sensors/eve.json"))
ALERT_PATH = Path(os.getenv("ALERT_PATH", "/var/log/ics-ids/alerts.jsonl"))
POLL_SECONDS = max(0.1, float(os.getenv("SENSOR_POLL_SECONDS", "0.5")))
HEARTBEAT_PATH = os.getenv("SENSOR_HEARTBEAT_PATH", "")
ROLLING = os.getenv('SURICATA_ROLLING') == '1'


def surviving_logs():
    if not ROLLING:
        return [EVE_PATH] if EVE_PATH.is_file() else []
    logs = sorted(EVE_PATH.parent.glob("eve-????-??-??-??-??.json"))
    for obsolete in logs[:-32]:
        obsolete.unlink(missing_ok=True)
    return logs[-32:]


def follow() -> None:
    emitted: dict[tuple[str, str], None] = {}
    offsets = {}
    initialized = False
    while True:
        try:
            paths = surviving_logs()
            if HEARTBEAT_PATH:
                heartbeat = Path(HEARTBEAT_PATH)
                heartbeat.parent.mkdir(parents=True, exist_ok=True)
                temporary = heartbeat.with_suffix(".tmp")
                temporary.write_text(json.dumps({"timestamp": time.time(), "eve_exists": bool(paths),
                    "last_eve_write": max((p.stat().st_mtime for p in paths), default=None)}), encoding="utf-8")
                temporary.replace(heartbeat)
            offsets = {path: offset for path, offset in offsets.items() if path in paths}
            for path in paths:
                with path.open("rb") as stream:
                    length = path.stat().st_size
                    offset = offsets.get(path, 0 if initialized else length)
                    stream.seek(offset if offset <= length else 0)
                    while True:
                        position = stream.tell()
                        line = stream.readline()
                        if not line.endswith(b"\n"):
                            offsets[path] = position
                            break
                        try:
                            event = json.loads(line)
                        except (ValueError, RecursionError):
                            continue
                        if not isinstance(event, dict):
                            continue
                        alert = alert_from_suricata(event)
                        if alert is None:
                            continue
                        alert["sensor"] = os.getenv("SENSOR_NAME", "suricata")
                        key = str(alert["rule_id"]), str(alert["evidence"].get("flow_id", "unknown"))
                        if key not in emitted:
                            if len(emitted) >= 8192:
                                emitted.pop(next(iter(emitted)))
                            emitted[key] = None
                            append_alert(ALERT_PATH, alert)
            initialized = True
        except OSError as exc:
            print(f"Suricata evidence temporarily unavailable: {exc.strerror}", flush=True)
        sleep(POLL_SECONDS)


def main() -> None:
    print(json.dumps({"status": "following_suricata", "path": str(EVE_PATH)}), flush=True)
    follow()


if __name__ == "__main__":
    main()
