"""Read-only, local IDS dashboard for the isolated demonstration lab."""
import secrets
import base64
import hmac
import json
import os
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .packet_window import capture_window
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
    try:
        containers = json.loads((ROOT / 'health' / 'containers.json').read_bytes())
    except (OSError, ValueError):
        containers = {}
    return {'containers': containers, 'traffic': rates, 'receipts': receipts,
            'correlation': correlated_receipts(), 'alerts': recent,
            'incidents': incident_summary(recent), 'demonstration': DEMO.snapshot(),
            'scenario_report': report,
            'wazuh': WAZUH.snapshot(),
            'scenario': scenario,
            'followers': {name: follower_health(name) for name in ('mqtt', 'dnp3', 'dmz')},
            'points': {'ot': 'Suricata observes DNP3 and MQTT; telemetry rules produce additional alerts.',
                       'boundary': 'Passive boundary Suricata, gateway events, and HTTP header capture; verify live sensor health.'}}


SESSION_SECONDS = 8 * 3600
sessions = {}
session_lock = threading.Lock()


def create_session(role):
    now = time.monotonic()
    with session_lock:
        for key in [key for key, (_, expiry) in sessions.items() if expiry <= now]:
            del sessions[key]
        token = secrets.token_urlsafe(32)
        sessions[token] = (role, now + SESSION_SECONDS)
    return token


def session_role(headers):
    token = headers.get('Authorization', '').removeprefix('Bearer ')
    if not headers.get('Authorization', '').startswith('Bearer '):
        return None
    with session_lock:
        role, expiry = sessions.get(token, (None, 0))
        if expiry > time.monotonic():
            return role
        sessions.pop(token, None)
    return None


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
            if not isinstance(body, dict):
                raise ValueError('Invalid request')
            path = urlsplit(self.path).path
            if path == '/api/login':
                requested = body.get('role')
                password = body.get('password')
                expected = {'admin': ADMIN_PASSWORD, 'viewer': PASSWORD}.get(requested, '')
                if (len(expected) < 12 or not isinstance(password, str)
                        or not hmac.compare_digest(expected.encode(), password.encode())):
                    self.send_json(HTTPStatus.UNAUTHORIZED, {'error': 'Sign-in failed'})
                    return
                self.send_json(HTTPStatus.OK, {'token': create_session(requested), 'role': requested})
                return
            if path == '/api/logout':
                with session_lock:
                    sessions.pop(self.headers.get('Authorization', '').removeprefix('Bearer '), None)
                self.send_json(HTTPStatus.OK, {})
                return
            role = session_role(self.headers)
            if not role and not self.authorized():
                self.send_json(HTTPStatus.UNAUTHORIZED, {'error': 'Sign in to BridgeWatch'})
                return
            # Preserve existing Basic-authenticated API clients during migration.
            legacy_password = body.get('admin_password')
            legacy_admin = (role is None and isinstance(legacy_password, str) and len(ADMIN_PASSWORD) >= 12
                            and hmac.compare_digest(legacy_password.encode(), ADMIN_PASSWORD.encode()))
            if role != 'admin' and not legacy_admin:
                self.send_json(HTTPStatus.FORBIDDEN, {'error': 'Administrator sign-in required'})
                return
            if path == '/api/capture':
                packet_data = capture_window(ROOT / 'captures', body.get('point'))
                self.send_response(HTTPStatus.OK)
                self.send_header('Content-Type', 'application/vnd.tcpdump.pcap')
                self.send_header('Content-Length', str(len(packet_data)))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                self.wfile.write(packet_data)
                return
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
        path = urlsplit(self.path).path
        if path != '/' and not session_role(self.headers) and not self.authorized():
            self.send_json(HTTPStatus.UNAUTHORIZED, {'error': 'Sign in to BridgeWatch'})
            return
        if path == '/':
            body = Path(__file__).with_name('ids_dashboard.html').read_bytes()
            content_type = 'text/html; charset=utf-8'
        elif path == '/api/trace':
            trace = parse_qs(urlsplit(self.path).query).get('id', [''])[0]
            if not 0 < len(trace) <= 200:
                self.send_json(HTTPStatus.BAD_REQUEST, {'error': 'Invalid trace ID'})
                return
            self.send_json(HTTPStatus.OK, correlated_receipts(trace))
            return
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
