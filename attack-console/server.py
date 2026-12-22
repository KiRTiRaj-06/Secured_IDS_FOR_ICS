"""Authenticated case catalogue, local interface identity and archived reports."""

import json
import os
import re
import sqlite3
import wazuh_demo
import socket
import threading
import time
from uuid import uuid4
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from experiments import initialize, detail, history
from mqtt_validation import CASES as MQTT_CHECKS, publish_check
from web_security import DemoHandler, Sessions, request_origin, valid_password

ASSETS = Path(__file__).resolve().parent
SESSIONS = Sessions("bw_experiment")
HOST_PORT = int(os.getenv("CONSOLE_HOST_PORT", "8094"))
IDS_PORT = int(os.getenv("LAB_IDS_PORT", "8092"))
HOSTS = {f"127.0.0.1:{HOST_PORT}", f"localhost:{HOST_PORT}"}
CATALOGUE = [item for item in json.loads((ASSETS / "catalogue.json").read_text(encoding="utf-8"))
             if not item.get("http_check")]
CASES = {item["id"]: item for item in CATALOGUE}
CHECK_LOCK = threading.Lock()
NEXT_DEMO = 0
REPORTS = Path(os.getenv("ATTACK_CONSOLE_REPORTS", "/reports"))
RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}")
MAX_REPORT_BYTES = 1024 * 1024
FILES = {
    "/": ("index.html", "text/html"),
    "/console.css": ("console.css", "text/css"),
    "/console.js": ("console.js", "text/javascript"),
}


def timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def field(row, key):
    value = row.get(key)
    return value[:240] if isinstance(value, str) else ""


def rules(row, key):
    values = row.get(key)
    if not isinstance(values, list):
        return []
    return list(dict.fromkeys(item[:240] for item in values[:100] if isinstance(item, str)))


def report(run_id, detail=False):
    if not RUN_ID.fullmatch(run_id):
        return None
    path = REPORTS / (run_id + ".json")
    try:
        if path.is_symlink() or not path.is_file():
            return None
        with path.open("rb") as source:
            payload = source.read(MAX_REPORT_BYTES + 1)
        if len(payload) > MAX_REPORT_BYTES:
            return None
        row = json.loads(payload)
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(row, dict) or row.get("run_id") != run_id:
        return None
    started = timestamp(row.get("started_at"))
    result = {
        "id": run_id,
        "scenario": field(row, "scenario"),
        "started": started,
        "status": field(row, "status"),
    }
    if not detail:
        return result

    findings = row.get("findings")
    events = []
    untimed = 0
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            observed = timestamp(finding.get("timestamp"))
            if observed is None:
                untimed += 1
                continue
            events.append({
                "time": observed,
                "rule": field(finding, "rule_id"),
                "source": field(finding, "source"),
                "sensor": field(finding, "sensor"),
            })
    events.sort(key=lambda event: event["time"])
    origins = [value for value in (started, events[0]["time"] if events else None)
               if value is not None]
    start = min(origins, default=0)
    ended = timestamp(row.get("ended_at"))
    end = max(start, ended if ended is not None else start, events[-1]["time"] if events else start)
    for event in events:
        event["time"] = round(event["time"] - start, 3)
    return dict(result, duration=round(end - start, 3), events=events, untimed=untimed,
                expected=rules(row, "expected_rules"), observed=rules(row, "observed_rules"),
                correlation=field(row, "correlation"))


class ConsoleHandler(DemoHandler):
    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        # This page has external assets. The demo handler's nonce policy is for inline assets.
        BaseHTTPRequestHandler.end_headers(self)

    def reply(self, status, content, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def valid_host(self):
        if self.headers.get("Host", "").lower() in HOSTS:
            return True
        self.send_json(403, {"error": "Use the local console address."})
        return False

    def do_POST(self):
        if not self.valid_host():
            return
        if not request_origin(self.headers):
            self.send_json(403, {"error": "Use the console sign-in page."})
            return
        if self.path == "/api/logout":
            self.send_json(200, {}, SESSIONS.end(self.headers))
            return
        if self.path in ("/api/experiments", "/api/experiments/stop", "/api/detector-check", "/api/relay-check", "/api/wazuh-demo"):
            if not SESSIONS.role(self.headers):
                self.send_json(401, {"error": "Sign in to the console."})
                return
            if self.path in ("/api/experiments", "/api/experiments/stop"):
                self.send_json(410, {"error": "HTTP connectivity diagnostics have been retired."})
                return
            try:
                body = self.read_json(4096)
                if self.path in ("/api/detector-check", "/api/wazuh-demo"):
                    self.check_detector(body)
                elif self.path == "/api/relay-check":
                    if body:
                        raise ValueError
                    self.check_relay()
            except ValueError:
                self.send_json(400, {"error": "Invalid experiment request."})
            except sqlite3.Error:
                self.send_json(503, {"error": "Experiment history unavailable."})
            return
        if self.path != "/api/login":
            self.send_json(404, {"error": "Page unavailable"})
            return
        try:
            body = self.read_json()
        except ValueError:
            self.send_json(400, {"error": "Invalid sign-in request."})
            return
        status = SESSIONS.login(self.client_address[0], "operator", body.get("password"),
                                self.server.accounts)
        if status == HTTPStatus.OK:
            SESSIONS.end(self.headers)
            self.send_json(200, {}, SESSIONS.start("operator"))
        elif status == HTTPStatus.TOO_MANY_REQUESTS:
            self.send_json(status, {"error": "Too many attempts. Try again in a minute."})
        else:
            self.send_json(status, {"error": "Check your console password."})

    def check_detector(self, body):
        case_id = body.get("case_id")
        global NEXT_DEMO
        demo = self.path == "/api/wazuh-demo"
        if set(body) != {"case_id"} or not isinstance(case_id, str):
            raise ValueError
        if not (case_id in wazuh_demo.CASES if demo else CASES.get(case_id, {}).get("detector_check")):
            raise ValueError
        if not CHECK_LOCK.acquire(blocking=False):
            self.send_json(409, {"error": "A detector check is already in progress."})
            return
        run = "validation-" + uuid4().hex
        try:
            if demo:
                if time.monotonic() < NEXT_DEMO:
                    self.send_json(429, {"error": "Wait three seconds between synthetic checks."})
                    return
                NEXT_DEMO = time.monotonic() + 3
            endpoints = None
            if case_id in MQTT_CHECKS:
                endpoints = publish_check(case_id, run, self.connection.getsockname()[0])
            else:
                request = Path("/requests/request.json")
                temp = request.with_suffix(".tmp")
                temp.write_text(json.dumps(dict(id=run, case_id=case_id)), encoding="utf-8")
                temp.replace(request)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                result = Path("/results/result.json")
                if result.is_file():
                    record = json.loads(result.read_bytes())
                    if record.get("id") == run and record.get("status") in ("verified", "unconfirmed"):
                        if demo:
                            verified = (record["status"] == "verified" and record.get("rule") == case_id
                                        and record.get("event_id") == run.removeprefix("validation-"))
                            if verified:
                                self.send_json(200, dict(event_id=record["event_id"], rule=case_id))
                            else:
                                self.send_json(503, {"error": "Local delivery unconfirmed. Check the alert collector."})
                            return
                        if endpoints and any(record.get("network", {}).get(k) != v for k, v in endpoints.items()):
                            self.send_json(503, {"error": f"MQTT endpoint attribution unconfirmed for {run}."})
                            return
                        self.send_json(200, record)
                        return
                time.sleep(0.15)
            self.send_json(503, {"error": f"Delivery unconfirmed for {run}. Check the validation worker and collector."})
        except OSError:
            self.send_json(503, {"error": "Detector validation storage is unavailable."})
        finally:
            CHECK_LOCK.release()

    def check_relay(self):
        if not CHECK_LOCK.acquire(blocking=False):
            self.send_json(409, {"error": "A detector check is already in progress."})
            return
        try:
            started = time.time()
            console_ip = self.connection.getsockname()[0]
            with socket.create_connection(("experiment-relay", 20000), timeout=2,
                                          source_address=(console_ip, 0)) as client:
                source, source_port = client.getsockname()[:2]
                destination, destination_port = client.getpeername()[:2]
                client.recv(1)
            endpoints = dict(source_ip=source, source_port=source_port,
                             destination_ip=destination, destination_port=destination_port)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                for filename in ("alerts.jsonl", "alerts.jsonl.previous"):
                    path = Path("/observations") / filename
                    try:
                        with path.open("rb") as stream:
                            stream.seek(max(0, path.stat().st_size - 262144))
                            for raw in stream:
                                try:
                                    row = json.loads(raw)
                                except ValueError:
                                    continue
                                if (row.get("scenario") == "connection-validation"
                                        and row.get("rule_id") == "OT-DNP3-UNAUTHORIZED-SOURCE-001"
                                        and all(row.get(k) == v for k, v in endpoints.items())
                                        and (timestamp(row.get("timestamp")) or 0) >= started - 1
                                        and row.get("event_id")):
                                    self.send_json(200, dict(status="verified", **endpoints,
                                                   event_id=row["event_id"], rule=row["rule_id"]))
                                    return
                    except FileNotFoundError:
                        continue
                time.sleep(0.2)
            self.send_json(200, dict(status="unconfirmed", **endpoints))
        except OSError:
            self.send_json(503, {"error": "The dedicated connection-validation relay or collector is unavailable."})
        finally:
            CHECK_LOCK.release()

    def get_experiment(self, query):
        params = parse_qs(query, keep_blank_values=True)
        if "id" in params:
            record = detail(params["id"][0])
            self.send_json(200 if record else 404, record or {"error": "Unknown experiment."})
            return
        before = params.get("before", [""])[0]
        if before and not re.fullmatch(r"[0-9]{1,18}", before):
            self.send_json(400, {"error": "Invalid history cursor."})
            return
        self.send_json(200, history(int(before) if before else 2**63 - 1))

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/health":
            self.send_json(200, {"ready": True})
            return
        if not self.valid_host():
            return
        if url.path in FILES:
            name, content_type = FILES[url.path]
            self.reply(200, (ASSETS / name).read_bytes(), content_type)
        elif not SESSIONS.role(self.headers):
            self.send_json(401, {"error": "Sign in to the console."})
        elif url.path == "/api/wazuh-demo":
            query = parse_qs(url.query)
            case = query.get("case", [""])[0]
            key = query.get("event", [""])[0]
            if not url.query:
                self.send_json(200, wazuh_demo.CASES)
            elif case not in wazuh_demo.CASES or not re.fullmatch("[a-f0-9]{32}", key):
                self.send_json(400, {"error": "Invalid demo reference."})
            else:
                try:
                    path = Path("/wazuh-demo/status.json")
                    with path.open("rb") as stream:
                        snapshot = json.loads(stream.read(262144))
                    status = snapshot["status"] if 0 <= time.time() - snapshot["updated"] < 60 else "stale"
                    proof = wazuh_demo.confirmation(snapshot, case, key)
                    self.send_json(200, dict(status=status, proof=proof))
                except (OSError, ValueError, TypeError, KeyError, AttributeError):
                    self.send_json(200, dict(status="unavailable", proof=None))
        elif url.path == "/api/identity":
            self.send_json(200, {"ip": self.connection.getsockname()[0],
                                 "dashboard": f"https://localhost:{IDS_PORT}",
                                 "network": os.environ["CONSOLE_NETWORK"]})
        elif url.path == "/api/catalogue":
            self.send_json(200, CATALOGUE)
        elif url.path == "/api/experiments":
            try:
                self.get_experiment(url.query)
            except sqlite3.Error:
                self.send_json(503, {"error": "Experiment history unavailable."})
        elif url.path == "/api/runs":
            runs = [item for path in REPORTS.glob("*.json") if (item := report(path.stem))]
            runs.sort(key=lambda item: (item["started"] or 0, item["id"]), reverse=True)
            self.send_json(200, runs)
        elif url.path == "/api/run":
            run_id = parse_qs(url.query).get("id", [""])[0]
            result = report(run_id, detail=True)
            self.send_json(200 if result else 404, result or {"error": "Run unavailable"})
        else:
            self.send_json(404, {"error": "Page unavailable"})


if __name__ == "__main__":
    password = Path("/run/secrets/console_password").read_text(encoding="utf-8").strip()
    if not valid_password(password) or len(password.encode()) > 256:
        raise SystemExit("Set a dedicated console password with at least 12 characters and up to 256 bytes.")
    listen = os.getenv("ATTACK_CONSOLE_BIND", "127.0.0.1")
    port = int(os.getenv("ATTACK_CONSOLE_LISTEN_PORT", "8080"))
    with ThreadingHTTPServer((listen, port), ConsoleHandler) as server:
        initialize()
        server.accounts = {"operator": password}
        server.serve_forever()
