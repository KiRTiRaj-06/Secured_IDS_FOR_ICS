"""Run fixed telemetry regression checks through the IDS callback, without a plant network."""
import json
import ipaddress
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from . import detector, wazuh_demo
from .alerting import append_alert
from .experiment_alerts import lines
from .mqtt_security import PUBLISHERS

REQUEST = Path("/requests/request.json")
RESULT = Path("/results/result.json")
FEED = Path("/evidence/alerts.jsonl")
EXPECTED = {
    "FDI-04": "OT-RANGE-001", "FDI-05": "OT-RATE-001",
    "REP-01": "OT-REPLAY-001", "MQTT-08": "OT-FLOOD-001",
    "REP-02": "OT-DELAYED-001", "INT-01": "OT-INTEGRITY-001",
}
TOPICS = {source: topic for topic, source in PUBLISHERS.items()}


def exercise(case, run):
    now = datetime.now(timezone.utc)
    def sample(sequence, value, source="simulated-outstation", age=0, **fields):
        data = dict(source=source, point="tank_level_pct", asset_id="PLC-T01",
                    timestamp=(now - timedelta(seconds=age)).isoformat(), value=value,
                    sequence=sequence, run_id=run, scenario="detector-validation", **fields)
        packet = SimpleNamespace(topic=TOPICS[source], payload=json.dumps(data).encode())
        detector.on_message(None, None, packet)

    point = detector.POLICY.points["tank_level_pct"]
    if case == "FDI-04":
        sample(1, point.maximum + 1)
    elif case == "FDI-05":
        sample(1, point.minimum)
        sample(2, point.minimum + point.max_delta + 1)
    elif case == "REP-01":
        sample(1, 50)
        sample(1, 50)
    elif case == "MQTT-08":
        for step in range(1, detector.POLICY.rate_limit_messages + 2):
            sample(step, 50)
    elif case == "REP-02":
        sample(1, 50, age=30)
    elif case == "INT-01":
        fields = dict(process_session=int(now.timestamp()), process_sequence=1,
                      sample_time=now.isoformat(), trace_id=run)
        sample(1, 50, source="process-simulator", **fields)
        sample(1, 51, source="dnp3-outstation", **fields)
        detector.integrity.sweep(time.monotonic())


def save(data):
    tmp = RESULT.with_suffix(".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    tmp.replace(RESULT)


def verify(case, run, network=None):
    if network is not None:
        if (case not in ("FDI-04", "REP-01", "MQTT-08") or not isinstance(network, dict)
                or network.get("client_id") != run or network.get("topic") != "bridgewatch/validation/request"
                or network.get("protocol") != "MQTT" or network.get("transport") != "tcp"
                or network.get("destination_port") != 1883
                or type(network.get("source_port")) is not int or not 0 < network["source_port"] <= 65535):
            raise ValueError("Invalid MQTT validation receipt")
        for key in ("source_ip", "destination_ip"):
            ipaddress.ip_address(network[key])
    # Separate independent validation runs from each other and from the live subscriber.
    detector.WINDOWS.clear()
    detector.last_sample.clear()
    detector.integrity = detector.Integrity(detector.emit_alert, detector.record_comparison)
    detector.VALIDATION_CONTEXT = network
    try:
        exercise(case, run)
    finally:
        detector.VALIDATION_CONTEXT = None
    deadline = time.monotonic() + 2.5
    while True:
        matches = [r for r in lines(FEED, run.encode()) if r.get("run_id") == run
                   and r.get("scenario") == "detector-validation" and r.get("sensor") == "python-ids"
                   and r.get("rule_id") == EXPECTED[case] and r.get("event_id")
                   and (not network or (
                       r.get("evidence", {}).get("validation_transport") == "mqtt-fixture-request"
                       and all(r.get(k) == network[k] for k in (
                           "source_ip", "source_port", "destination_ip", "destination_port"))))]
        if matches:
            return dict(status="verified", rule=EXPECTED[case], event_id=matches[0]["event_id"],
                        **({"network": network} if network else {}))
        if time.monotonic() >= deadline:
            return dict(status="unconfirmed", rule=EXPECTED[case], **({"network": network} if network else {}))
        time.sleep(0.2)


def synthetic_check(case, run):
    record = wazuh_demo.event(case, run)
    append_alert(FEED, record)
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if any(all(row.get(k) == v for k, v in record.items())
               for row in lines(FEED.with_name("alert.json"), run.encode())):
            return dict(status="verified", rule=case, event_id=record["event_id"])
        time.sleep(0.25)
    return dict(status="unconfirmed", rule=case)


def main():
    last = json.loads(RESULT.read_bytes())["id"] if RESULT.is_file() else None
    next_demo = 0
    while True:
        try:
            if REQUEST.is_file() and 0 <= time.time() - REQUEST.stat().st_mtime < 6:
                request = json.loads(REQUEST.read_bytes())
                run, case = request["id"], request["case_id"]
                if run != last and re.fullmatch(r"validation-[a-f0-9]{32}", run) and (case in EXPECTED or case in wazuh_demo.CASES):
                    last = run
                    save(dict(id=run, status="processing"))
                    if case in wazuh_demo.CASES:
                        if time.monotonic() < next_demo:
                            result = dict(status="unconfirmed", rule=case)
                        else:
                            next_demo = time.monotonic() + 3
                            result = synthetic_check(case, run)
                    else:
                        result = verify(case, run, request.get("network"))
                    save(dict(id=run, case_id=case, **result))
        except (OSError, ValueError, KeyError, TypeError):
            logging.exception("Detector validation failed")
        time.sleep(0.2)


if __name__ == "__main__":
    main()
