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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from typing import Any

import paho.mqtt.client as mqtt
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
latest: dict[str, Any] = {"connected": False, "message": "Waiting for process telemetry"}
telemetry_by_source: dict[str, dict[str, Any]] = {}
received_at: dict[str, float] = {}
process_progress: dict[str, tuple[object, float]] = {}
attack_observation: dict[str, Any] = {}
latest_lock = Lock()
mqtt_client: mqtt.Client | None = None


def on_connect(client: mqtt.Client, _userdata: object, _flags: object, reason_code: object, _properties: object) -> None:
    if reason_code == 0:
        client.subscribe(TELEMETRY_TOPIC, qos=1)
        with latest_lock:
            latest["connected"] = True


def on_message(_client: mqtt.Client, _userdata: object, packet: mqtt.MQTTMessage) -> None:
    try:
        message = json.loads(packet.payload)
        if isinstance(message, dict):
            if asset_id(message) not in ASSET_BY_ID:
                return
            receipt("process-reference" if message.get('source') == 'process-simulator'
                    else "L2-hmi-receive", message)
            with latest_lock:
                latest.clear()
                latest.update(message)
                latest["connected"] = True
                source = stream_key(message)
                telemetry_by_source[source] = {**message, "connected": True}
                received_at[source] = time.monotonic()
                if message.get('process_sequence') is not None and not message.get('attack_run_id'):
                    seq = message['process_sequence']
                    if seq != process_progress.get(source, (None, 0))[0]:
                        process_progress[source] = (seq, time.monotonic())
                if message.get("attack_run_id"):
                    attack_observation.update(run_id=message["attack_run_id"], value=message.get("value"),
                        sequence=message.get("sequence"), received_at=time.monotonic(), source=source)
    except (json.JSONDecodeError, UnicodeDecodeError):
        pass


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ICS Lab HMI</title><style>
:root{font-family:Arial,sans-serif;color:#16222a;background:#eef3f4}body{margin:0}.bar{background:#163b4a;color:#fff;padding:16px 24px;font-weight:700}.layout{max-width:920px;margin:28px auto;padding:0 20px;display:grid;gap:20px;grid-template-columns:1.1fr .9fr}.panel{background:#fff;border:1px solid #bfd0d5;padding:22px;border-radius:6px}.tank{height:280px;border:6px solid #245468;position:relative;background:#e8f0f1;overflow:hidden}.water{position:absolute;bottom:0;width:100%;background:#2d9c9c;transition:height .35s}.level{font-size:46px;font-weight:700;margin:12px 0}.status{color:#38624d;font-weight:700}.control{display:grid;grid-template-columns:1fr auto;gap:12px;align-items:center;border-top:1px solid #d6e0e2;padding:14px 0}.control:first-of-type{border-top:0}.switch{padding:9px 14px;border:1px solid #245468;border-radius:4px;background:#fff;color:#163b4a;font-weight:700;cursor:pointer}.switch.active{background:#245468;color:#fff}.meta{color:#53666d;font-size:14px}@media(max-width:650px){.layout{grid-template-columns:1fr}.tank{height:220px}}</style></head>
<body><div class="bar">ICS Lab HMI - Simulated Tank Process</div><main class="layout"><section class="panel"><div class="meta" id="connection">Connecting to simulator</div><div class="level" id="level">--%</div><div class="tank"><div class="water" id="water"></div></div><p class="meta" id="details">No telemetry received yet.</p></section><section class="panel"><h2>Operator Controls</h2><p class="meta">Commands apply only to the Docker lab process simulator.</p><div class="control"><span>Inlet valve</span><button class="switch" id="inlet" onclick="toggle('set_inlet','inlet')">Loading</button></div><div class="control"><span>Transfer pump</span><button class="switch" id="pump" onclick="toggle('set_pump','pump')">Loading</button></div><p class="status" id="result"></p></section></main><script>
let process={};async function refresh(){try{const r=await fetch('/api/state');process=await r.json();const p=process.process_state||{};const level=Number(process.value);document.getElementById('connection').textContent=process.connected?'Live MQTT telemetry':'Waiting for process telemetry';document.getElementById('level').textContent=Number.isFinite(level)?level.toFixed(1)+'%':'--%';document.getElementById('water').style.height=(Number.isFinite(level)?level:0)+'%';document.getElementById('details').textContent='Sequence: '+(process.sequence??'--')+' | Updated: '+(process.timestamp??'--');button('inlet',!!p.inlet_open);button('pump',!!p.pump_enabled)}catch(e){document.getElementById('connection').textContent='HMI connection unavailable'}}function button(id,on){const b=document.getElementById(id);b.textContent=on?'ON':'OFF';b.classList.toggle('active',on)}async function toggle(command,id){const key=id==='inlet'?'inlet_open':'pump_enabled';const value=!(process.process_state||{})[key];const r=await fetch('/api/command',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({command,value})});const answer=await r.json();document.getElementById('result').textContent=answer.accepted?'Command sent to soft PLC.':answer.reason}refresh();setInterval(refresh,1000);</script></body></html>"""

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


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/api/overview":
            with latest_lock:
                now = time.monotonic()
                payload = {"telemetry": {
                    source: {**item, "age_seconds": round(now - received_at.get(source, now), 1),
                             "process_stalled": source in process_progress and now - process_progress[source][1] > 10,
                             "fresh": now - received_at.get(source, 0) < 10}
                    for source, item in telemetry_by_source.items()},
                    "alerts": recent_alerts(), "receipts": latest_receipts(),
                    "correlation": correlated_receipts(), "traffic": meter.sample(),
                    "attack_observation": {**attack_observation,
                        "seconds_since_injection": round(now - attack_observation.get("received_at", now), 1),
                        "recent_injection": bool(attack_observation) and now - attack_observation["received_at"] < 2},
                    "assets": ASSETS, "observation": "MQTT messages received at HMI"}
            self.send_json(HTTPStatus.OK, payload)
            return
        if self.path == "/api/state":
            with latest_lock:
                self.send_json(HTTPStatus.OK, dict(telemetry_by_source.get("process-simulator", {"connected": False})))
            return
        if self.path == "/":
            encoded = PAGE.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return
        if self.path == '/plant':
            encoded = Path(__file__).with_name('training_plant.html').read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return
        if self.path == "/demo":
            encoded = Path(__file__).with_name("presentation.html").read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return
        self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/command":
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 1024:
                raise ValueError("command body is too large")
            command = json.loads(self.rfile.read(size))
            if not isinstance(command, dict) or command.get("command") not in {"set_pump", "set_inlet"} or not isinstance(command.get("value"), bool):
                raise ValueError("invalid command")
            assert mqtt_client is not None
            result = mqtt_client.publish(COMMAND_TOPIC, json.dumps(command), qos=1)
            if result.rc != mqtt.MQTT_ERR_SUCCESS:
                raise ValueError("MQTT publish failed")
            self.send_json(HTTPStatus.ACCEPTED, {"accepted": True})
        except (AssertionError, ValueError, json.JSONDecodeError) as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"accepted": False, "reason": str(exc)})

    def log_message(self, _format: str, *_args: object) -> None:
        return


def main() -> None:
    global mqtt_client
    mqtt_client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="ics-lab-hmi")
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
