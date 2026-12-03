"""Read-only Level 3.5 telemetry gateway and authenticated lab dashboard."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import paho.mqtt.client as mqtt

from .alerting import write_alert
from .flow_evidence import receipt
from .training_assets import ASSETS, ASSET_BY_ID, asset_id, stream_key


MQTT_HOST = os.getenv("MQTT_HOST", "mosquitto")
MQTT_PORT = int(os.getenv("MQTT_PORT", "1883"))
MQTT_TOPIC = os.getenv("MQTT_TOPIC", "ot/lab/telemetry")
HTTP_HOST = os.getenv("GATEWAY_HOST", "0.0.0.0")
HTTP_PORT = int(os.getenv("GATEWAY_PORT", "8080"))
ALERT_PATH = os.getenv("ALERT_PATH", "/var/log/ics-ids/alerts.jsonl")
JWT_SECRET = os.getenv("JWT_SECRET", "").encode("utf-8")
JWT_TTL_SECONDS = 1800
VIEWER_USER = os.getenv("DASHBOARD_VIEWER_USER", "viewer")
VIEWER_PASSWORD = os.getenv("DASHBOARD_VIEWER_PASSWORD", "")
ADMIN_USER = os.getenv("DASHBOARD_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("DASHBOARD_ADMIN_PASSWORD", "")
AUTH_READY = (len(JWT_SECRET) >= 32 and len(VIEWER_PASSWORD) >= 12
              and len(ADMIN_PASSWORD) >= 12 and VIEWER_USER != ADMIN_USER
              and VIEWER_PASSWORD != ADMIN_PASSWORD
              and not any(value.startswith("replace-this") for value in
                          (JWT_SECRET.decode("utf-8"), VIEWER_PASSWORD, ADMIN_PASSWORD)))

state_lock = threading.Lock()
rate_lock = threading.Lock()
telemetry: dict[str, dict[str, Any]] = {}
received_at: dict[str, float] = {}
packet_count = 0
packet_feed: deque[dict[str, Any]] = deque(maxlen=20)
api_requests: dict[str, deque[float]] = defaultdict(deque)
login_failures: dict[str, deque[float]] = defaultdict(deque)
alert_cooldowns: dict[tuple[str, str], float] = {}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def issue_token(username: str, role: str) -> str:
    now = int(time.time())
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64url(json.dumps({"sub": username, "role": role, "iat": now, "exp": now + JWT_TTL_SECONDS}, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode("ascii")
    signature = hmac.new(JWT_SECRET, signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{b64url(signature)}"


def verify_token(token: str) -> dict[str, Any] | None:
    try:
        header, payload, signature = token.split(".")
        signing_input = f"{header}.{payload}".encode("ascii")
        expected = b64url(hmac.new(JWT_SECRET, signing_input, hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            return None
        decoded_header = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if not isinstance(decoded_header, dict) or not isinstance(claims, dict):
            return None
        if decoded_header.get("alg") != "HS256" or int(claims.get("exp", 0)) <= int(time.time()):
            return None
        if claims.get("role") not in {"viewer", "admin"}:
            return None
        return claims
    except (ValueError, TypeError, json.JSONDecodeError, binascii.Error, UnicodeDecodeError, AttributeError):
        return None


def record_mqtt(_client: mqtt.Client, _userdata: object, packet: mqtt.MQTTMessage) -> None:
    global packet_count
    try:
        message = json.loads(packet.payload)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return
    if not isinstance(message, dict):
        return
    # Only the SCADA/DNP3 stream is forwarded to the enterprise view.
    if message.get("source") != "dnp3-outstation":
        return
    if asset_id(message) not in ASSET_BY_ID:
        return
    receipt("L35-dmz-receive", message)
    source = stream_key(message)
    normalized = {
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
        telemetry[source] = normalized
        packet_feed.appendleft(normalized)


def client_ip(handler: BaseHTTPRequestHandler) -> str:
    peer = handler.client_address[0] if handler.client_address else "unknown"
    return str(peer)


def emit_security_alert(rule_id: str, severity: str, reason: str, address: str, evidence: dict[str, Any]) -> None:
    now = time.monotonic()
    key = (rule_id, address)
    if now - alert_cooldowns.get(key, float("-inf")) < 60:
        return
    alert_cooldowns[key] = now
    write_alert(
        # Wazuh tails this shared, curated JSONL file on the sensor host.
        Path(ALERT_PATH),
        sensor="it-ot-gateway",
        rule_id=rule_id,
        severity=severity,
        evidence={"reason": reason, **evidence},
        event={"source": address, "protocol": "HTTP-dashboard", "scenario": "dmz-security"},
    )


def api_limit(address: str) -> tuple[bool, int, bool]:
    now = time.monotonic()
    with rate_lock:
        for stale_address in [key for key, values in api_requests.items() if not values or now - values[-1] > 60]:
            api_requests.pop(stale_address, None)
        requests = api_requests[address]
        while requests and now - requests[0] > 60:
            requests.popleft()
        requests.append(now)
        recent = sum(now - item <= 30 for item in requests)
        return len(requests) <= 120, len(requests), recent > 50


def add_login_failure(address: str) -> tuple[int, bool]:
    now = time.monotonic()
    with rate_lock:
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
        failures = login_failures[address]
        while failures and now - failures[0] > 60:
            failures.popleft()
        return len(failures) > 5


REMOTE_PAGE = Path(__file__).with_name('company_dashboard.html').read_text(encoding='utf-8')


class Handler(BaseHTTPRequestHandler):
    server_version = "ICSReadOnlyGateway"

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        nonce = getattr(self, "csp_nonce", "")
        self.send_header("Content-Security-Policy", f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'nonce-{nonce}'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
        super().end_headers()

    def send_json(self, status: HTTPStatus, payload: dict[str, Any], cookie: str | None = None) -> None:
        encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(encoded)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(encoded)

    def api_guard(self) -> tuple[str, dict[str, Any]] | None:
        address = client_ip(self)
        allowed, count, scraping = api_limit(address)
        if scraping:
            emit_security_alert("OT-DMZ-API-SCRAPING-001", "high", "API request volume exceeded 50 requests in 30 seconds", address, {"requests_30s": count})
        if not allowed:
            emit_security_alert("OT-DMZ-API-RATE-001", "high", "API request limit exceeded 120 requests in 60 seconds", address, {"requests_60s": count})
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "request limit exceeded"})
            return None
        if not AUTH_READY and urlsplit(self.path).path != "/api/login":
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "dashboard credentials are not configured"})
            return None
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "authentication required"})
            return None
        token = cookie.get("ics_dashboard")
        claims = verify_token(token.value) if token and AUTH_READY else None
        if claims is None:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "authentication required"})
            return None
        return address, claims

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/health":
            self.send_json(HTTPStatus.OK, {"status": "ok", "auth_configured": AUTH_READY, "read_only": True})
            return
        if path == "/":
            self.csp_nonce = b64url(secrets.token_bytes(18))
            page = REMOTE_PAGE.replace("<style>", '<style nonce="__NONCE__">').replace("<script>", '<script nonce="__NONCE__">').replace("__NONCE__", self.csp_nonce)
            encoded = page.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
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
                age = max(0, time.monotonic() - received_at.get(source, float('-inf')))
                current[source] = {**item, 'age_seconds': round(age, 1) if source in received_at else None,
                                   'fresh': source in received_at and age <= 15}
            payload = {"telemetry": current, "packets": list(packet_feed), "packet_count": packet_count,
                       "read_only": True, "role": claims['role'], "server_time": time.time(), 'assets': ASSETS}
        for item in payload["telemetry"].values():
            receipt("L4-dashboard-api", item)
        self.send_json(HTTPStatus.OK, payload)

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/api/logout":
            self.send_json(HTTPStatus.OK, {"ok": True}, "ics_dashboard=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
            return
        if path != "/api/login":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        address = client_ip(self)
        allowed, count, scraping = api_limit(address)
        if scraping:
            emit_security_alert("OT-DMZ-API-SCRAPING-001", "high", "API request volume exceeded 50 requests in 30 seconds", address, {"requests_30s": count})
        if not allowed:
            emit_security_alert("OT-DMZ-API-RATE-001", "high", "API request limit exceeded 120 requests in 60 seconds", address, {"requests_60s": count})
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "request limit exceeded"})
            return
        if not AUTH_READY:
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Dashboard configuration is invalid. Check .env: JWT secret must be at least 32 bytes; both passwords at least 12 characters and different; usernames must differ. Replace example values, then recreate the gateway container."})
            return
        if login_blocked(address):
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "login temporarily blocked"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 2048:
                raise ValueError("request too large")
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise ValueError("invalid login request")
            username = str(body.get("username", ""))[:128]
            password = str(body.get("password", ""))[:256]
            accounts = {VIEWER_USER: (VIEWER_PASSWORD, "viewer"), ADMIN_USER: (ADMIN_PASSWORD, "admin")}
            account = accounts.get(username)
            expected_password = account[0] if account else "invalid-user-password-placeholder"
            password_ok = hmac.compare_digest(password.encode("utf-8"), expected_password.encode("utf-8")) and account is not None
            if not password_ok:
                failures, brute_force = add_login_failure(address)
                if brute_force:
                    emit_security_alert("OT-DASH-AUTH-BRUTEFORCE-001", "critical", "More than five failed dashboard logins in 60 seconds", address, {"failed_attempts_60s": failures})
                    self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "login temporarily blocked"})
                else:
                    self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid username or password"})
                return
            clear_login_failures(address)
            role = account[1]
            token = issue_token(username, role)
            cookie = f"ics_dashboard={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={JWT_TTL_SECONDS}"
            self.send_json(HTTPStatus.OK, {"role": role, "expires_in": JWT_TTL_SECONDS}, cookie)
        except (ValueError, json.JSONDecodeError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid login request"})

    def log_message(self, _format: str, *_args: object) -> None:
        return


def main() -> None:
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="ics-it-ot-readonly-gateway")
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
