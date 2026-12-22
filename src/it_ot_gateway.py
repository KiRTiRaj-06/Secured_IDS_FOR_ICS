"""Read-only Level 3.5 telemetry gateway and authenticated lab dashboard."""

from __future__ import annotations

import ipaddress
import socket
import hmac
import json
import os
import threading
import time
from collections import defaultdict, deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import paho.mqtt.client as mqtt

from .mqtt_security import configure_tls, telemetry as decode_telemetry
from .web_security import DemoHandler, HTTPS, Sessions, request_origin, valid_password

from .alerting import write_alert
from .measurement import advances, quality
from .flow_evidence import receipt
from .training_assets import ASSETS, ASSET_BY_ID, asset_id, stream_key


MQTT_HOST = os.getenv("MQTT_HOST", "mosquitto")
MQTT_PORT = int(os.getenv("MQTT_PORT", "1883"))
MQTT_TOPIC = os.getenv("MQTT_TOPIC", "ot/lab/telemetry")
HTTP_HOST = os.getenv("GATEWAY_HOST", "0.0.0.0")
HTTP_PORT = int(os.getenv("GATEWAY_PORT", "8080"))
ALERT_PATH = os.getenv("ALERT_PATH", "/var/log/ics-ids/alerts.jsonl")
VIEWER_USER = os.getenv("DASHBOARD_VIEWER_USER", "viewer")
VIEWER_PASSWORD = os.getenv("DASHBOARD_VIEWER_PASSWORD", "")
ADMIN_USER = os.getenv("DASHBOARD_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("DASHBOARD_ADMIN_PASSWORD", "")
AUTH_READY = (valid_password(VIEWER_PASSWORD) and valid_password(ADMIN_PASSWORD)
              and VIEWER_USER != ADMIN_USER and VIEWER_PASSWORD != ADMIN_PASSWORD)
SESSIONS = Sessions("ics_dashboard")
TRUSTED_PROXY = os.getenv("LAB_TRUSTED_PROXY", "")

state_lock = threading.Lock()
rate_lock = threading.Lock()
telemetry: dict[str, dict[str, Any]] = {}
received_at: dict[str, float] = {}
advanced_at: dict[str, float] = {}
packet_count = 0
packet_feed: deque[dict[str, Any]] = deque(maxlen=20)
api_requests: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=121))
login_failures: dict[str, deque[float]] = defaultdict(deque)
alert_cooldowns: dict[tuple[str, str], float] = {}


def record_mqtt(_client: mqtt.Client, _userdata: object, packet: mqtt.MQTTMessage) -> None:
    global packet_count
    try:
        message = decode_telemetry(packet.payload, getattr(packet, "topic", None))
    except ValueError:
        return
    # Only the SCADA/DNP3 stream is forwarded to the enterprise view.
    if message.get("source") != "dnp3-outstation":
        return
    if asset_id(message) not in ASSET_BY_ID:
        return
    source = stream_key(message)
    try:
        receipt("L35-dmz-receive", message)
    except OSError:
        pass
    normalized = {
        "sample_time": message.get("sample_time"),
        "process_session": message.get("process_session"),
        "run_id": message.get("run_id"),
        "source": message['source'],
        "asset_id": asset_id(message),
        "asset_name": ASSET_BY_ID[asset_id(message)]['name'],
        "protocol": message.get("protocol"),
        "point": message.get("point"),
        "value": message.get("value"),
        "unit": message.get("unit"),
        "sequence": message.get("sequence"),
        "timestamp": message.get("timestamp"),
        "received_at": time.time(),
        "scenario": message.get("scenario"),
        "process_state": message.get("process_state"),
        "trace_id": message.get("trace_id"),
        "process_sequence": message.get("process_sequence"),
    }
    with state_lock:
        packet_count += 1
        received_at[source] = time.monotonic()
        normalized["packet_id"] = packet_count
        if advances(normalized, telemetry.get(source)):
            telemetry[source] = normalized
            advanced_at[source] = received_at[source]
        packet_feed.appendleft(normalized)


def client_ip(handler: BaseHTTPRequestHandler) -> str:
    peer = handler.client_address[0] if handler.client_address else "unknown"
    if TRUSTED_PROXY and handler.headers.get("X-Lab-Client-IP"):
        try:
            if peer in socket.gethostbyname_ex(TRUSTED_PROXY)[2]:
                return str(ipaddress.ip_address(handler.headers["X-Lab-Client-IP"]))
        except (OSError, ValueError):
            pass
    return str(peer)


def emit_security_alert(rule_id: str, severity: str, reason: str, address: str,
                        evidence: dict[str, Any], peer=None, local=None) -> None:
    now = time.monotonic()
    key = (rule_id, address)
    if now - alert_cooldowns.get(key, float("-inf")) < 60:
        return
    if len(alert_cooldowns) >= 512:
        alert_cooldowns.pop(next(iter(alert_cooldowns)))
    alert_cooldowns[key] = now
    write_alert(
        # Wazuh tails this shared, curated JSONL file on the sensor host.
        Path(ALERT_PATH),
        sensor="it-ot-gateway",
        rule_id=rule_id,
        severity=severity,
        evidence={"reason": reason, **evidence, "origin_client": address},
        event={"source": address, "destination": str(local[0]) if local else None,
               "source_ip": str(peer[0]) if peer else None,
               "source_port": peer[1] if peer else None,
               "destination_port": local[1] if local else None,
               "transport": "tcp" if peer and local else None,
               "protocol": "HTTP-dashboard", "scenario": "dmz-security"},
    )


def api_limit(address: str) -> tuple[bool, int, bool]:
    now = time.monotonic()
    with rate_lock:
        for stale_address in [key for key, values in api_requests.items() if not values or now - values[-1] > 60]:
            api_requests.pop(stale_address, None)
        if address not in api_requests and len(api_requests) >= 256:
            api_requests.pop(next(iter(api_requests)))
        requests = api_requests[address]
        while requests and now - requests[0] > 60:
            requests.popleft()
        requests.append(now)
        recent = sum(now - item <= 30 for item in requests)
        return len(requests) <= 120, len(requests), recent > 50


def add_login_failure(address: str) -> tuple[int, bool]:
    now = time.monotonic()
    with rate_lock:
        if address not in login_failures and len(login_failures) >= 256:
            login_failures.pop(next(iter(login_failures)))
        failures = login_failures[address]
        while failures and now - failures[0] > 60:
            failures.popleft()
        failures.append(now)
        return len(failures), len(failures) > 5


def clear_login_failures(address: str) -> None:
    with rate_lock:
        login_failures.pop(address, None)


def login_blocked(address: str) -> bool:
    now = time.monotonic()
    with rate_lock:
        failures = login_failures.get(address, deque())
        while failures and now - failures[0] > 60:
            failures.popleft()
        if not failures:
            login_failures.pop(address, None)
        return len(failures) > 5


class Handler(DemoHandler):
    server_version = "ICSReadOnlyGateway"

    def security_alert(self, rule, severity, reason, address, evidence):
        emit_security_alert(rule, severity, reason, address, evidence,
                            self.connection.getpeername(), self.connection.getsockname())

    def api_guard(self) -> tuple[str, dict[str, Any]] | None:
        address = client_ip(self)
        allowed, count, scraping = api_limit(address)
        if scraping:
            self.security_alert("OT-DMZ-API-SCRAPING-001", "high", "API request volume exceeded 50 requests in 30 seconds", address, {"requests_30s": count})
        if not allowed:
            self.security_alert("OT-DMZ-API-RATE-001", "high", "API request limit exceeded 120 requests in 60 seconds", address, {"requests_60s": count})
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "request limit exceeded"})
            return None
        if not AUTH_READY and urlsplit(self.path).path != "/api/login":
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "dashboard credentials are not configured"})
            return None
        role = SESSIONS.role(self.headers) if AUTH_READY else None
        if role is None:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "authentication required"})
            return None
        return address, {"role": role}

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/health":
            self.send_json(HTTPStatus.OK, {"status": "ok", "auth_configured": AUTH_READY, "read_only": True})
            return
        if path == "/":
            self.send_page("company_dashboard.html")
            return
        if path not in {"/api/telemetry", "/api/admin/status"}:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        access = self.api_guard()
        if access is None:
            return
        _address, claims = access
        if path == "/api/admin/status":
            if claims.get("role") != "admin":
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "admin role required"})
                return
            self.send_json(HTTPStatus.OK, {"role": "admin", "read_only": True, "control_routes": 0})
            return
        with state_lock:
            current = {}
            for source, item in telemetry.items():
                now = time.monotonic()
                current[source] = {**item, **quality(item, now - received_at[source], now - advanced_at[source])}
            payload = {"telemetry": current, "packets": list(packet_feed), "packet_count": packet_count,
                       "read_only": True, "role": claims['role'], "server_time": time.time(), 'assets': ASSETS}
        for item in payload["telemetry"].values():
            try:
                receipt("L4-dashboard-api", item)
            except OSError:
                pass
        self.send_json(HTTPStatus.OK, payload)

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if HTTPS and not request_origin(self.headers):
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Same-origin JSON request required"})
            return
        if path == "/api/logout":
            self.send_json(HTTPStatus.OK, {"ok": True}, SESSIONS.end(self.headers))
            return
        if path != "/api/login":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        address = client_ip(self)
        allowed, count, scraping = api_limit(address)
        if scraping:
            self.security_alert("OT-DMZ-API-SCRAPING-001", "high", "API request volume exceeded 50 requests in 30 seconds", address, {"requests_30s": count})
        if not allowed:
            self.security_alert("OT-DMZ-API-RATE-001", "high", "API request limit exceeded 120 requests in 60 seconds", address, {"requests_60s": count})
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "request limit exceeded"})
            return
        if not AUTH_READY:
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Dashboard configuration is invalid. Check .env: Both passwords must contain at least 12 characters and be different. Usernames must differ. Replace example values, then recreate the gateway container."})
            return
        if login_blocked(address):
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "login temporarily blocked"})
            return
        try:
            body = self.read_json()
            username = body.get("username")
            password = body.get("password")
            if not isinstance(username, str) or not isinstance(password, str):
                raise ValueError("invalid login request")
            accounts = {VIEWER_USER: (VIEWER_PASSWORD, "viewer"), ADMIN_USER: (ADMIN_PASSWORD, "admin")}
            account = accounts.get(username)
            expected_password = account[0] if account else "invalid-user-password-placeholder"
            password_ok = hmac.compare_digest(password.encode("utf-8"), expected_password.encode("utf-8")) and account is not None
            if not password_ok:
                failures, brute_force = add_login_failure(address)
                if brute_force:
                    self.security_alert("OT-DASH-AUTH-BRUTEFORCE-001", "critical", "More than five failed dashboard logins in 60 seconds", address, {"failed_attempts_60s": failures})
                    self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "login temporarily blocked"})
                else:
                    self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid username or password"})
                return
            clear_login_failures(address)
            role = account[1]
            self.send_json(HTTPStatus.OK, {"role": role, "expires_in": SESSIONS.lifetime}, SESSIONS.start(role))
        except (ValueError, json.JSONDecodeError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid login request"})

    def log_message(self, _format: str, *_args: object) -> None:
        return


def main() -> None:
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="ics-it-ot-readonly-gateway")
    configure_tls(client)
    client.on_connect = lambda connected, _userdata, _flags, reason, _properties: connected.subscribe(MQTT_TOPIC, qos=1) if reason == 0 else None
    client.on_message = record_mqtt
    client.connect(MQTT_HOST, MQTT_PORT, keepalive=30)
    client.loop_start()
    server = ThreadingHTTPServer((HTTP_HOST, HTTP_PORT), Handler)
    print(json.dumps({"status": "read_only_gateway", "listen": f"{HTTP_HOST}:{HTTP_PORT}", "auth_configured": AUTH_READY, "mqtt_topic": MQTT_TOPIC, "command_routes": 0}), flush=True)
    try:
        server.serve_forever()
    finally:
        server.shutdown()
        client.loop_stop()
        client.disconnect()


if __name__ == "__main__":
    main()
