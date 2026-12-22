"""Collect bounded local alert records without sharing the output file with producers."""

import json
import os
import socket
import time
from uuid import uuid4
from pathlib import Path


def append_bounded(path, packet, limit):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and path.stat().st_size + len(packet) > limit:
        path.replace(path.with_name(path.name + ".previous"))
    with path.open("ab") as stream:
        stream.write(packet)


def publish(output, record):
    from .alerting import network_fields
    record.setdefault("event_id", uuid4().hex)
    network_fields(record)
    line = json.dumps(record, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    for path in dict.fromkeys((output, output.with_name("alert.json"))):
        append_bounded(path, line, 16 * 1024**2)


def main():
    from .experiment_alerts import Router
    endpoint = Path(os.getenv("ALERT_SOCKET", "/run/lab-alerts/collector.sock"))
    output = Path(os.getenv("ALERT_PATH", "/var/log/ics-ids/alerts.jsonl"))
    endpoint.unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
        server.bind(str(endpoint))
        endpoint.chmod(0o660)
        server.settimeout(1)
        router = None
        next_poll = 0
        try:
            while True:
                if time.monotonic() >= next_poll:
                    try:
                        router = router or Router(output.parent)
                        router.poll(lambda row: publish(output, row))
                    except (OSError, ValueError, TypeError, KeyError) as exc:
                        print(f"HTTP evidence routing error: {exc}", flush=True)
                    next_poll = time.monotonic() + 2
                try:
                    packet = server.recv(32_769)
                except TimeoutError:
                    continue
                if len(packet) > 32_768:
                    continue
                try:
                    record = json.loads(packet)
                except (ValueError, RecursionError):
                    continue
                if not isinstance(record, dict) or not isinstance(record.get("rule_id"), str):
                    continue
                try:
                    publish(output, record)
                except (OSError, ValueError) as exc:
                    print(f"Alert store could not write evidence: {exc}", flush=True)
        finally:
            endpoint.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
