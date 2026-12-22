"""Local HTTP regression checks; no broker, containers, or process commands needed."""
import importlib
from datetime import datetime, timezone
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.update(JWT_SECRET="check-secret-" * 5,
                  DASHBOARD_VIEWER_PASSWORD="check-viewer-password",
                  DASHBOARD_ADMIN_PASSWORD="check-admin-password")
gateway = importlib.import_module("src.it_ot_gateway")


class GatewayChecks(unittest.TestCase):
    def test_security_boundary(self):
        with tempfile.TemporaryDirectory() as folder:
            gateway.ALERT_PATH = str(Path(folder) / "alerts.jsonl")
            server = ThreadingHTTPServer(("127.0.0.1", 0), gateway.Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"

            def request(path, body=None, cookie=None):
                headers = {"Content-Type": "application/json"}
                if cookie:
                    headers["Cookie"] = cookie
                req = urllib.request.Request(base + path, headers=headers,
                    data=json.dumps(body).encode() if body is not None else None)
                try:
                    return urllib.request.urlopen(req, timeout=3)
                except urllib.error.HTTPError as exc:
                    return exc

            try:
                self.assertEqual(request("/api/telemetry").status, 401)
                page = request("/")
                html = page.read().decode('utf-8')
                self.assertIn('Northstar Utilities', html)
                self.assertIn('nonce="', html)
                self.assertEqual(page.headers["X-Frame-Options"], "DENY")
                self.assertIn("frame-ancestors 'none'", page.headers["Content-Security-Policy"])
                login = request("/api/login", {"username": gateway.VIEWER_USER,
                                                "password": gateway.VIEWER_PASSWORD})
                self.assertEqual(login.status, 200)
                cookie = login.headers["Set-Cookie"].split(";", 1)[0]
                self.assertEqual(request("/api/telemetry?refresh=1", cookie=cookie).status, 200)
                self.assertEqual(request("/api/admin/status", cookie=cookie).status, 403)
                self.assertEqual(request("/api/command", {}, cookie).status, 404)
                with patch.object(gateway, 'receipt'):
                    gateway.record_mqtt(None, None, SimpleNamespace(payload=json.dumps({
                        'source': 'dnp3-outstation', 'value': 125, 'sequence': 7,
                        'point': 'tank_level_pct', 'process_sequence': 7, 'process_session': 123,
                        'sample_time': datetime.now(timezone.utc).isoformat(),
                        'timestamp': datetime.now(timezone.utc).isoformat(), 'trace_id': 'test:7'}).encode()))
                    result = json.loads(request('/api/telemetry', cookie=cookie).read())
                    self.assertTrue(result['read_only'])
                    self.assertEqual(result['role'], 'viewer')
                    self.assertTrue(result['telemetry']['dnp3-outstation']['fresh'])
                    self.assertEqual(result['telemetry']['dnp3-outstation']['value'], 125)
                    gateway.received_at['dnp3-outstation'] -= 16
                    result = json.loads(request('/api/telemetry', cookie=cookie).read())
                    self.assertFalse(result['telemetry']['dnp3-outstation']['fresh'])
                    gateway.record_mqtt(None, None, SimpleNamespace(payload=json.dumps({
                        'source': 'process-simulator', 'value': 42, 'point': 'tank_level_pct',
                        'sequence': 9, 'timestamp': datetime.now(timezone.utc).isoformat()}).encode()))
                    self.assertNotIn('process-simulator', gateway.telemetry)
                for _ in range(6):
                    response = request("/api/login", {"username": "wrong", "password": "wrong"})
                self.assertEqual(response.status, 429)
                self.assertEqual(request("/api/login", {"username": gateway.VIEWER_USER,
                    "password": gateway.VIEWER_PASSWORD}).status, 429)
                gateway.api_requests.clear()
                for _ in range(121):
                    response = request("/api/telemetry", cookie=cookie)
                self.assertEqual(response.status, 429)
                rules = {json.loads(row)["rule_id"] for row in Path(gateway.ALERT_PATH).read_text().splitlines()}
                self.assertTrue({"OT-DASH-AUTH-BRUTEFORCE-001", "OT-DMZ-API-RATE-001",
                                 "OT-DMZ-API-SCRAPING-001"}.issubset(rules))
            finally:
                server.shutdown()
                server.server_close()
                thread.join()


if __name__ == "__main__":
    unittest.main()
