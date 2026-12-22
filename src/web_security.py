"""Session and request controls for the local HTTPS demo pages."""

import hmac
import json
import os
import secrets
import threading
import time
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit


HTTPS = os.getenv("LAB_HTTPS") == "1"


def request_origin(headers):
    try:
        origin = urlsplit(headers.get("Origin", ""))
        return (origin.scheme == ("https" if HTTPS else "http")
                and origin.netloc.casefold() == headers.get("Host", "").casefold()
                and bool(origin.hostname) and not origin.username and not origin.password
                and origin.path in ("", "/") and not origin.query and not origin.fragment
                and headers.get("Content-Type", "").split(";", 1)[0].strip().lower() == "application/json")
    except ValueError:
        return False


def valid_password(password):
    return len(password) >= 12 and not password.startswith("replace-this")


class Sessions:
    def __init__(self, cookie_name, lifetime=1800):
        self.cookie_name = cookie_name
        self.lifetime = lifetime
        self.lock = threading.Lock()
        self.tokens = {}
        self.failures = {}

    def cookie(self, token="", age=0):
        secure = "; Secure" if HTTPS else ""
        return f"{self.cookie_name}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={age}{secure}"

    def token(self, headers):
        try:
            cookie = SimpleCookie(headers.get("Cookie", "")).get(self.cookie_name)
        except CookieError:
            return ""
        return cookie.value if cookie else ""

    def start(self, role):
        token = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self.lock:
            self.tokens = {key: value for key, value in self.tokens.items() if value[1] > now}
            if len(self.tokens) >= 256:
                self.tokens.pop(next(iter(self.tokens)))
            self.tokens[token] = (role, now + self.lifetime)
        return self.cookie(token, self.lifetime)

    def role(self, headers):
        token = self.token(headers)
        with self.lock:
            role, expiry = self.tokens.get(token, (None, 0))
            if expiry > time.monotonic():
                return role
            self.tokens.pop(token, None)
        return None

    def end(self, headers):
        with self.lock:
            self.tokens.pop(self.token(headers), None)
        return self.cookie()

    def login(self, address, role, password, accounts):
        now = time.monotonic()
        with self.lock:
            self.failures = {key: value for key, value in self.failures.items() if value[1] > now}
            count, expiry = self.failures.get(address, (0, now + 60))
            if count >= 5:
                return HTTPStatus.TOO_MANY_REQUESTS
            expected = accounts.get(role, "") if isinstance(role, str) else ""
            if (isinstance(password, str) and valid_password(expected)
                    and hmac.compare_digest(password.encode(), expected.encode())):
                self.failures.pop(address, None)
                return HTTPStatus.OK
            if len(self.failures) >= 256 and address not in self.failures:
                self.failures.pop(next(iter(self.failures)))
            self.failures[address] = (count + 1, expiry)
        return HTTPStatus.UNAUTHORIZED


class DemoHandler(BaseHTTPRequestHandler):
    timeout = 8

    def send_json(self, status, payload, cookie=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self, limit=2048):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= limit:
                raise ValueError
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise ValueError
        except (ValueError, RecursionError) as exc:
            raise ValueError("Invalid JSON request") from exc
        return body

    def send_page(self, name):
        self.csp_nonce = secrets.token_urlsafe(18)
        html = Path(__file__).with_name(name).read_text(encoding="utf-8")
        if "__HMI_SESSION_SCRIPT__" in html:
            script = Path(__file__).with_name("hmi_session.js").read_text(encoding="utf-8")
            html = html.replace("__HMI_SESSION_SCRIPT__", script)
        if "__LIVE_PACKET_MAP_SCRIPT__" in html:
            script = Path(__file__).with_name("live_packet_map.js").read_text(encoding="utf-8")
            html = html.replace("__LIVE_PACKET_MAP_SCRIPT__", script)
        for placeholder, setting, default in (("__HMI_PORT__", "LAB_HMI_PORT", "8090"),
                                                ("__IDS_PORT__", "LAB_IDS_PORT", "8092")):
            port = os.getenv(setting, default)
            html = html.replace(placeholder, port if port.isdecimal() else default)
        for tag in ("style", "script"):
            html = html.replace(f"<{tag}>", f'<{tag} nonce="{self.csp_nonce}">')
        body = html.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def end_headers(self):
        nonce = getattr(self, "csp_nonce", "")
        self.send_header("Content-Security-Policy", f"default-src 'self'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; style-src-attr 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, _format, *_args):
        pass
