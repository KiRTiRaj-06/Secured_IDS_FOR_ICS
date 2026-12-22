"""Receive fixed fixture requests and attribute them to a broker-observed connection."""
import hmac
import ipaddress
import json
import logging
import re
import time
from pathlib import Path

import paho.mqtt.client as mqtt
from mqtt_validation import BROKER, PORT, TOPIC, CASES, signature

REQUEST = Path("/requests/request.json")
LOG = Path("/broker-log/validation.log")
RUN = re.compile(r"validation-[a-f0-9]{32}")
CONNECTION = re.compile(r"^(\d+): New client connected from ([^ ]+):(\d+) as (validation-[a-f0-9]{32}) \(")


def broker_source(run_id, issued_at):
    deadline = time.monotonic() + 1
    while time.monotonic() < deadline:
        try:
            with LOG.open("rb") as stream:
                stream.seek(max(0, LOG.stat().st_size - 65536))
                log = stream.read().decode("utf-8", errors="replace")
            for line in reversed(log.splitlines()):
                match = CONNECTION.match(line)
                if match and match[4] == run_id and abs(int(match[1]) - issued_at) <= 5:
                    return str(ipaddress.ip_address(match[2])), int(match[3])
        except FileNotFoundError:
            pass
        time.sleep(0.1)
    raise ValueError("Missing matching broker connection record")


def main():
    secret = Path("/run/secrets/console_password").read_text(encoding="utf-8").strip()
    completed = {}
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="bridgewatch-validation-receiver")

    def connected(connection, _userdata, _flags, code, _properties):
        if not code.is_failure:
            connection.subscribe(TOPIC, qos=1)

    def received(connection, _userdata, message):
        if message.topic != TOPIC or message.retain or len(message.payload) > 1024:
            return
        try:
            data = json.loads(message.payload)
            if not isinstance(data, dict) or set(data) != {"id", "case_id", "issued_at", "signature"}:
                return
            run_id, case, issued = data["id"], data["case_id"], data["issued_at"]
            if (not isinstance(run_id, str) or not RUN.fullmatch(run_id)
                    or case not in CASES or type(issued) is not int
                    or not 0 <= time.time() - issued <= 8
                    or not isinstance(data["signature"], str)
                    or not hmac.compare_digest(data["signature"], signature(secret, run_id, case, issued))):
                return
            now = time.time()
            for key in list(completed):
                if now - completed[key] > 20:
                    del completed[key]
            if run_id in completed:
                return
            source, sport = broker_source(run_id, issued)
            if not 0 < sport <= 65535:
                return
            destination, dport = connection.socket().getpeername()[:2]
            record = dict(id=run_id, case_id=case, network=dict(
                source_ip=source, source_port=sport, destination_ip=destination, destination_port=dport,
                protocol="MQTT", transport="tcp", client_id=run_id, topic=TOPIC))
            temp = REQUEST.with_suffix(".mqtt.tmp")
            temp.write_text(json.dumps(record), encoding="utf-8")
            temp.replace(REQUEST)
            completed[run_id] = now
        except (KeyError, OSError, ValueError, TypeError):
            logging.exception("MQTT fixture receipt could not be verified")

    client.on_connect = connected
    client.on_message = received
    client.connect_async(BROKER, PORT, keepalive=15)
    client.loop_forever(retry_first_connection=True)


if __name__ == "__main__":
    main()
