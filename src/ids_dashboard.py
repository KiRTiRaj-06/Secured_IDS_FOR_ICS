"""Read-only, local IDS dashboard for the isolated demonstration lab."""
import base64
import hmac
import json
import os
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .capture_metrics import CaptureMeter
from .flow_evidence import latest_receipts, correlated_receipts
from .wazuh_reader import WazuhReader
from .scenario_controller import ScenarioController
from .demo_evidence import DemoEvidence, observed_rates, incident_summary, epoch
from .training_assets import PRIMARY_ASSET

ROOT = Path(os.getenv('IDS_EVIDENCE_DIR', '/var/log/ics-ids'))
USER = os.getenv('DASHBOARD_VIEWER_USER', 'viewer')
PASSWORD = os.getenv('DASHBOARD_VIEWER_PASSWORD', '')
ADMIN_PASSWORD = os.getenv('DASHBOARD_ADMIN_PASSWORD', '')
METER = CaptureMeter(ROOT / 'captures')
WAZUH = WazuhReader()
REPORTS = Path(os.getenv('IDS_REPORTS_DIR', '/reports'))
SCENARIOS = ScenarioController(REPORTS / 'demonstration')
DEMO = DemoEvidence(REPORTS / 'demonstration')
ACTION_LOCK = threading.Lock()
traffic = {}
traffic_lock = threading.Lock()


def sample_loop():
    global traffic
    while True:
        try:
            sample = observed_rates(METER.sample(), time.time())
            with traffic_lock:
                traffic = sample
            DEMO.record(sample, SCENARIOS.snapshot())
        except OSError:
            with traffic_lock:
                traffic = {}
        time.sleep(1.1)


def alerts():
    path = ROOT / 'alerts.jsonl'
    try:
        with path.open('rb') as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 524288))
            lines = f.read().splitlines()
    except OSError:
        return None
    result = []
    for line in lines:
        try:
            row = json.loads(line)
            if isinstance(row, dict):
                result.append(row)
        except (ValueError, UnicodeDecodeError):
            continue
    return list(reversed(result[-500:]))


def follower_health(name):
    try:
        data = json.loads((ROOT / 'health' / (name + '-follower.json')).read_text(encoding='utf-8'))
        age = time.time() - float(data['timestamp'])
        if not 0 <= age < 10:
            return 'stale heartbeat'
        return 'follower running; EVE file ' + ('present' if data.get('eve_exists') else 'missing')
    except (OSError, ValueError, KeyError, TypeError):
        return 'heartbeat unavailable'


def overview():
    with traffic_lock:
        rates = dict(traffic)
    rates = observed_rates(rates, time.time())
    recent = alerts()
    scenario = SCENARIOS.snapshot()
    report = None
    launch_id = scenario.get('launch_id', '')
    if launch_id and Path(launch_id).name == launch_id:
        try:
            report = json.loads((REPORTS / 'live-runs' / (launch_id + '.json')).read_text(encoding='utf-8'))
            report.pop('findings', None)
        except (OSError, ValueError):
            pass
    receipts = latest_receipts()
    for row in receipts.values():
        stamp = epoch(row.get('observed_at'))
        row['fresh'] = stamp is not None and 0 <= time.time() - stamp <= 15
    return {'traffic': rates, 'receipts': receipts,
            'correlation': correlated_receipts(), 'alerts': recent,
            'incidents': incident_summary(recent), 'demonstration': DEMO.snapshot(),
            'scenario_report': report,
            'wazuh': WAZUH.snapshot(),
            'scenario': scenario,
            'followers': {name: follower_health(name) for name in ('mqtt', 'dnp3', 'dmz')},
            'points': {'ot': 'Suricata observes DNP3 and MQTT; telemetry rules produce additional alerts.',
                       'boundary': 'Passive boundary Suricata, gateway events, and HTTP header capture; verify live sensor health.'}}


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if not self.authorized():
            self.send_json(HTTPStatus.UNAUTHORIZED, {'error': 'Viewer login required'})
            return
        host = self.headers.get('Host', '')
        origin = self.headers.get('Origin', '')
        parsed = urlsplit(origin)
        if (parsed.scheme != 'http' or parsed.netloc != host or parsed.path not in ('', '/')
                or parsed.hostname not in ('127.0.0.1', 'localhost')
                or self.headers.get('Content-Type', '').split(';')[0].strip() != 'application/json'):
            self.send_json(HTTPStatus.FORBIDDEN, {'error': 'Local same-origin JSON request required'})
            return
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 1024:
                raise ValueError('Invalid request size')
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict) or not isinstance(body.get('admin_password'), str):
                raise ValueError('Invalid request')
            if len(ADMIN_PASSWORD) < 12 or not hmac.compare_digest(body['admin_password'].encode(), ADMIN_PASSWORD.encode()):
                self.send_json(HTTPStatus.FORBIDDEN, {'error': 'Administrator authorization failed'})
                return
            path = urlsplit(self.path).path
            with ACTION_LOCK:
                if path == '/api/baseline/start':
                    if SCENARIOS.snapshot().get('status') == 'running':
                        raise RuntimeError('Stop the scenario before recording normal traffic')
                    result = DEMO.start_baseline()
                elif path == '/api/scenario/start':
                    if (DEMO.snapshot().get('baseline') or {}).get('status') == 'collecting':
                        raise RuntimeError('Wait for the normal baseline to finish')
                    result = SCENARIOS.start(body.get('scenario'), body.get('asset_id', PRIMARY_ASSET))
                elif path == '/api/scenario/cancel':
                    result = SCENARIOS.cancel()
                else:
                    self.send_json(HTTPStatus.NOT_FOUND, {'error': 'Unknown endpoint'})
                    return
            self.send_json(HTTPStatus.ACCEPTED, result)
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {'error': str(exc)})
        except RuntimeError as exc:
            self.send_json(HTTPStatus.CONFLICT, {'error': str(exc)})
        except OSError:
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {'error': 'Unable to launch scenario'})

    def do_GET(self):
        if not self.authorized():
            self.send_response(HTTPStatus.UNAUTHORIZED)
            self.send_header('WWW-Authenticate', 'Basic realm="ICS IDS lab", charset="UTF-8"')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        path = urlsplit(self.path).path
        if path == '/':
            body = Path(__file__).with_name('ids_dashboard.html').read_bytes()
            content_type = 'text/html; charset=utf-8'
        elif path == '/api/overview':
            body = json.dumps(overview()).encode()
            content_type = 'application/json'
        else:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        self.send_response(HTTPStatus.OK)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        header = self.headers.get('Authorization', '')
        try:
            scheme, value = header.split(' ', 1)
            decoded = base64.b64decode(value, validate=True).decode('utf-8')
            name, password = decoded.split(':', 1)
            return bool(PASSWORD) and scheme.lower() == 'basic' and hmac.compare_digest(name.encode(), USER.encode()) and hmac.compare_digest(password.encode(), PASSWORD.encode())
        except (ValueError, UnicodeDecodeError):
            return False

    def log_message(self, _format, *_args):
        pass


def main():
    if not PASSWORD or len(PASSWORD) < 12:
        raise SystemExit('Set DASHBOARD_VIEWER_PASSWORD to at least 12 characters')
    threading.Thread(target=sample_loop, daemon=True).start()
    threading.Thread(target=WAZUH.run, daemon=True).start()
    server = ThreadingHTTPServer(('0.0.0.0', int(os.getenv('IDS_PORT', '8080'))), Handler)
    print('IDS console running; passive monitoring with authorized bounded lab scenarios', flush=True)
    server.serve_forever()


if __name__ == '__main__':
    main()
