"""Generate controlled telemetry events inside the isolated Compose network."""

from __future__ import annotations

import json
import os
import signal
import re
from dataclasses import asdict
from .evidence import synthetic_label
from .policy import load_policy
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import paho.mqtt.client as mqtt

from .mqtt_security import configure_tls

STOP = False


def stop(_signum: int, _frame: object) -> None:
    global STOP
    STOP = True


def main() -> None:
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    host = os.getenv("MQTT_HOST", "127.0.0.1")
    port = int(os.getenv("MQTT_PORT", "1883"))
    topic = os.getenv("MQTT_TOPIC", "ot/lab/telemetry")
    scenario = os.getenv("SCENARIO", "benign").lower()
    run_id = os.getenv("RUN_ID")
    if not run_id or run_id == "local-demo":
        run_id = "run-" + uuid.uuid4().hex
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", run_id):
        raise SystemExit("Invalid run identifier")
    interval = max(0.05, float(os.getenv("PUBLISH_INTERVAL", "1.0")))
    max_messages = max(0, int(os.getenv("MAX_MESSAGES", "0")))
    event_path = Path(os.getenv("EVENT_PATH", "output/events.jsonl"))
    if scenario not in {"benign", "fdi", "replay", "flood"}:
        raise SystemExit("SCENARIO must be benign, fdi, replay, or flood")

    directory = Path(os.getenv("MANIFEST_PATH", "data/manifests"))
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / (run_id + ".json")
    if event_path.exists():
        with event_path.open("rb") as history:
            for line in history:
                try:
                    prior = json.loads(line)
                except ValueError:
                    continue
                if isinstance(prior, dict) and prior.get("run_id") == run_id:
                    raise SystemExit("Run identifier already present in evidence")
    manifest = {"schema_version": 2, "run_id": run_id, "scenario": scenario, "status": "started",
                "source": "simulated-outstation", "point": "tank_level_pct", "asset_id": "PLC-T01",
                "started_at": datetime.now(timezone.utc).isoformat(), "onset": None,
                "policy": asdict(load_policy()), "interval_seconds": interval, "requested": max_messages,
                "capture": None, "recovery": None, "revision": os.getenv("LAB_REVISION") or None}
    with destination.open("x", encoding="utf-8") as stream:
        json.dump(manifest, stream, indent=2)

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"sim-{run_id}")
    configure_tls(client)
    client.connect(host, port, keepalive=30)
    client.loop_start()
    count = 0
    emitted = 0
    completed = False
    benign_level = 50.0
    replay_payload: dict[str, object] | None = None
    try:
        while not STOP and (max_messages == 0 or count < max_messages):
            count += 1
            level = benign_level + (count % 7) * 0.2
            if scenario == "fdi" and count >= 5:
                level = 125.0
            event: dict[str, object] = {
                "schema_version": 1,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "run_id": run_id,
                "scenario": scenario,
                "source": "simulated-outstation",
                "point": "tank_level_pct",
                "value": round(level, 2),
                "unit": "%",
                "sequence": count,
            }
            if scenario == "replay":
                if replay_payload is None:
                    replay_payload = event.copy()
                else:
                    event = replay_payload.copy()
                    event["timestamp"] = datetime.now(timezone.utc).isoformat()

            client.publish(topic, json.dumps(event, separators=(",", ":")), qos=1)
            # Ground truth stays in the evidence file, outside the detector input.
            event["label"] = synthetic_label(event, count)
            if event["label"] and not manifest["onset"]:
                manifest["onset"] = event["timestamp"]
            event_path.parent.mkdir(parents=True, exist_ok=True)
            with event_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(event, separators=(",", ":")) + "\n")
            emitted += 1
            print(json.dumps({"published": event}, separators=(",", ":")), flush=True)
            time.sleep(interval / 8 if scenario == "flood" else interval)
        completed = True
    finally:
        manifest.update(status="finished" if completed and (not max_messages or emitted == max_messages) else "interrupted",
                        events=emitted, ended_at=datetime.now(timezone.utc).isoformat())
        temp = destination.with_suffix(".tmp")
        temp.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        temp.replace(destination)
        client.disconnect()
        client.loop_stop()


if __name__ == "__main__":
    main()
