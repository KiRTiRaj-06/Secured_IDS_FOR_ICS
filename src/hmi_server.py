"""Minimal localhost HMI for the simulated tank process.

The HMI never connects to real control equipment.  It publishes narrowly
validated commands to the private lab MQTT broker and renders live telemetry.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from http import HTTPStatus
from http.server import ThreadingHTTPServer
from threading import Lock
from typing import Any

import paho.mqtt.client as mqtt

from .mqtt_security import configure_tls, telemetry
from .web_security import DemoHandler, Sessions, request_origin
from .measurement import advances, quality
from .flow_evidence import receipt, latest_receipts, correlated_receipts
from .capture_metrics import meter
from .training_assets import ASSETS, ASSET_BY_ID, asset_id, stream_key


HOST = os.getenv("MQTT_HOST", "127.0.0.1")
PORT = int(os.getenv("MQTT_PORT", "1883"))
TELEMETRY_TOPIC = os.getenv("MQTT_TOPIC", "ot/lab/telemetry")
COMMAND_TOPIC = os.getenv("COMMAND_TOPIC", "ot/lab/command")
HTTP_HOST = os.getenv("HMI_HOST", "0.0.0.0")
HTTP_PORT = int(os.getenv("HMI_PORT", "8080"))
ALERT_PATH = os.getenv("ALERT_PATH", "/var/log/ics-ids/alerts.jsonl")
telemetry_by_source: dict[str, dict[str, Any]] = {}
received_at: dict[str, float] = {}
process_progress: dict[str, tuple[object, float]] = {}
attack_observation: dict[str, Any] = {}
latest_lock = Lock()
mqtt_client: mqtt.Client | None = None


def on_connect(client: mqtt.Client, _userdata: object, _flags: object, reason_code: object, _properties: object) -> None:
    if reason_code == 0:
        client.subscribe(TELEMETRY_TOPIC, qos=1)


def on_message(_client: mqtt.Client, _userdata: object, packet: mqtt.MQTTMessage) -> None:
    try:
        message = telemetry(packet.payload, getattr(packet, "topic", None))
    except ValueError:
        return
    publisher = message.get("source")
    if publisher not in {"process-simulator", "dnp3-outstation", "simulated-outstation", "dnp3-gateway"}:
        return
    try:
        receipt("process-reference" if publisher == "process-simulator" else "L2-hmi-receive", message)
    except OSError:
        pass
    with latest_lock:
        source = stream_key(message)
        received_at[source] = time.monotonic()
        if advances(message, telemetry_by_source.get(source)):
            telemetry_by_source[source] = {**message, "connected": True}
            process_progress[source] = (message.get("process_sequence"), received_at[source])
        if message.get("attack_run_id"):
            attack_observation.update(run_id=message["attack_run_id"], value=message.get("value"),
                sequence=message.get("sequence"), received_at=time.monotonic(), source=source)


ACCOUNTS = {
    "viewer": os.getenv("DASHBOARD_VIEWER_PASSWORD", ""),
    "operator": os.getenv("DASHBOARD_ADMIN_PASSWORD", ""),
}
SESSIONS = Sessions("ics_hmi")


def recent_alerts(limit: int = 20) -> list[dict[str, Any]]:
    try:
        with open(ALERT_PATH, "rb") as stream:
            stream.seek(0, 2)
            stream.seek(max(0, stream.tell() - 524288))
            content = stream.read()
    except FileNotFoundError:
        return []
    alerts: list[dict[str, Any]] = []
    for line in content.decode("utf-8", errors="ignore").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            alerts.append(event)
    return list(reversed(alerts[-limit:]))


class Handler(DemoHandler):
    def do_GET(self):
        pages = {"/": "hmi.html", "/plant": "training_plant.html", "/demo": "presentation.html"}
        if self.path in pages:
            self.send_page(pages[self.path])
            return
        role = SESSIONS.role(self.headers)
        if role is None:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in to the operator HMI"})
            return
        if self.path == "/api/session":
            self.send_json(HTTPStatus.OK, {"role": role})
        elif self.path == "/api/state":
            with latest_lock:
                item = dict(telemetry_by_source.get("process-simulator", {}))
                item["connected"] = quality(item, time.monotonic() - received_at.get("process-simulator", 0), limit=10)["fresh"]
            self.send_json(HTTPStatus.OK, item)
        elif self.path == "/api/overview":
            with latest_lock:
                now = time.monotonic()
                streams = {}
                for source, item in telemetry_by_source.items():
                    progress_age = now - process_progress[source][1]
                    state = quality(item, now - received_at[source], progress_age, limit=10)
                    streams[source] = {**item, **state, "connected": state["fresh"],
                                       "process_stalled": progress_age > 10}
                observation = dict(attack_observation)
            if observation:
                elapsed = now - observation["received_at"]
                observation.update(seconds_since_injection=round(elapsed, 1), recent_injection=elapsed < 2)
            self.send_json(HTTPStatus.OK, {
                "telemetry": streams, "alerts": recent_alerts(), "receipts": latest_receipts(),
                "correlation": correlated_receipts(), "traffic": meter.sample(),
                "attack_observation": observation, "assets": ASSETS,
            })
        else:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown endpoint"})

    def do_POST(self):
        if self.path not in {"/api/login", "/api/logout", "/api/command"}:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown endpoint"})
            return
        if not request_origin(self.headers):
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Same-origin JSON request required"})
            return
        try:
            body = self.read_json(1024)
        except ValueError as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        if self.path == "/api/login":
            role = body.get("role")
            result = SESSIONS.login(self.client_address[0], role, body.get("password"), ACCOUNTS)
            if ACCOUNTS["viewer"] == ACCOUNTS["operator"]:
                result = HTTPStatus.SERVICE_UNAVAILABLE
            if result != HTTPStatus.OK:
                message = "Too many attempts. Try again in one minute." if result == 429 else "Sign-in failed"
                self.send_json(result, {"error": message})
                return
            self.send_json(HTTPStatus.OK, {"role": role}, SESSIONS.start(role))
        elif self.path == "/api/logout":
            self.send_json(HTTPStatus.OK, {}, SESSIONS.end(self.headers))
        else:
            role = SESSIONS.role(self.headers)
            if role != "operator":
                self.send_json(HTTPStatus.FORBIDDEN if role else HTTPStatus.UNAUTHORIZED,
                               {"error": "Operator sign-in required"})
                return
            command, value = body.get("command"), body.get("value")
            if command not in ("set_pump", "set_inlet") or type(value) is not bool:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid command"})
                return
            if mqtt_client is None or not mqtt_client.is_connected():
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "MQTT broker unavailable"})
                return
            result = mqtt_client.publish(COMMAND_TOPIC, json.dumps({"command": command, "value": value}), qos=1)
            if result.rc != mqtt.MQTT_ERR_SUCCESS:
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "MQTT publish failed"})
                return
            self.send_json(HTTPStatus.ACCEPTED, {"accepted": True})


def main() -> None:
    global mqtt_client
    mqtt_client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="ics-lab-hmi")
    configure_tls(mqtt_client)
    mqtt_client.on_connect = on_connect
    mqtt_client.on_message = on_message
    mqtt_client.connect(HOST, PORT, keepalive=30)
    mqtt_client.loop_start()
    server = ThreadingHTTPServer((HTTP_HOST, HTTP_PORT), Handler)
    print(f"HMI listening on http://{HTTP_HOST}:{HTTP_PORT}", flush=True)
    try:
        server.serve_forever()
    finally:
        mqtt_client.loop_stop()
        mqtt_client.disconnect()


if __name__ == "__main__":
    main()
