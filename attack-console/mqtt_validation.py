"""Publish a single authenticated fixture request to the isolated MQTT broker."""
import hashlib
import hmac
import json
import time
from pathlib import Path

import paho.mqtt.client as mqtt

TOPIC = "bridgewatch/validation/request"
CASES = {"FDI-04", "REP-01", "MQTT-08"}
BROKER = "experiment-mqtt"
PORT = 1883


def signature(secret, run_id, case_id, issued_at):
    data = f"bridgewatch-validation/1/{run_id}/{case_id}/{issued_at}"
    return hmac.new(secret.encode(), data.encode(), hashlib.sha256).hexdigest()


def publish_check(case_id, run_id, source_ip):
    if case_id not in CASES:
        raise ValueError("Unknown MQTT validation case")
    secret = Path("/run/secrets/console_password").read_text(encoding="utf-8").strip()
    issued_at = int(time.time())
    payload = dict(id=run_id, case_id=case_id, issued_at=issued_at,
                   signature=signature(secret, run_id, case_id, issued_at))
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=run_id, protocol=mqtt.MQTTv311)
    accepted = []
    client.on_connect = lambda _c, _u, _f, code, _p: accepted.append(not code.is_failure)
    deadline = time.monotonic() + 3
    try:
        client.connect(BROKER, PORT, keepalive=10, bind_address=source_ip)
        sock = client.socket()
        source, sport = sock.getsockname()[:2]
        dest, dport = sock.getpeername()[:2]
        while not accepted and time.monotonic() < deadline:
            if client.loop(timeout=0.1) != mqtt.MQTT_ERR_SUCCESS:
                raise OSError("MQTT connection failed")
        if not accepted or not accepted[0]:
            raise OSError("Validation broker did not accept the connection")
        receipt = client.publish(TOPIC, json.dumps(payload), qos=1, retain=False)
        while not receipt.is_published() and time.monotonic() < deadline:
            if client.loop(timeout=0.1) != mqtt.MQTT_ERR_SUCCESS:
                raise OSError("MQTT validation publish failed")
        if not receipt.is_published():
            raise OSError("Missing MQTT publish acknowledgement")
        return dict(source_ip=source, source_port=sport, destination_ip=dest, destination_port=dport)
    finally:
        client.disconnect()
        client.loop(timeout=0.1)
