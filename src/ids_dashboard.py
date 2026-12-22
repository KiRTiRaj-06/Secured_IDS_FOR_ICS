"""Read-only, local IDS dashboard for the isolated demonstration lab."""
import json
import os
import re
import threading
import time
from http import HTTPStatus
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .measurement import quality
from .packet_window import capture_window
from .capture_metrics import CaptureMeter
from .flow_evidence import latest_receipts, correlated_receipts
from .wazuh_reader import WazuhReader
from .experiment_alerts import correlate
from .scenario_controller import ScenarioController
from .demo_evidence import DemoEvidence, observed_rates, incident_summary, epoch
from .web_security import DemoHandler, Sessions, request_origin, valid_password

ROOT = Path(os.getenv('IDS_EVIDENCE_DIR', '/var/log/ics-ids'))
PASSWORD = os.getenv('DASHBOARD_VIEWER_PASSWORD', '')
ADMIN_PASSWORD = os.getenv('DASHBOARD_ADMIN_PASSWORD', '')
METER = CaptureMeter(ROOT / 'captures')
REPORTS = Path(os.getenv('IDS_REPORTS_DIR', '/reports'))
CONFIRMATIONS = REPORTS / 'wazuh-confirmations.jsonl'
RESEARCH_PDF = REPORTS / 'BridgeWatch-Research-Report.pdf'
WAZUH = WazuhReader(CONFIRMATIONS)
SCENARIOS = ScenarioController(REPORTS / 'demonstration')
DEMO = DemoEvidence(REPORTS / 'demonstration')
ACTION_LOCK = threading.Lock()
traffic = {}
traffic_lock = threading.Lock()


def live_packets(query):
    try:
        with (ROOT / 'live-packets.json').open('rb') as feed:
            snapshot = json.loads(feed.read(2 * 1024 * 1024))
        events = snapshot.pop('events')
        snapshot['live'] = abs(time.time() - snapshot['observed']) < 5
    except (OSError, ValueError, TypeError, KeyError):
        return {'live': False, 'nodes': [], 'events': [], 'sequence': 0, 'missed': 0}

    after = query.get('after', [''])[0]
    session = query.get('session', [''])[0]
    snapshot['missed'] = 0
    if not snapshot['live']:
        events = []
    elif session == snapshot['session'] and after.isascii() and after.isdecimal() and len(after) <= 16:
        cursor = int(after)
        oldest = events[0][0] if events else snapshot['sequence'] + 1
        snapshot['missed'] = max(0, oldest - cursor - 1)
        events = [event for event in events if event[0] > cursor]
    else:
        now_ms = time.time() * 1000
        events = [event for event in events[-150:] if now_ms - event[1] < 1200]
    snapshot['events'] = events
    return snapshot


def sample_loop():
    global traffic
    while True:
        try:
            sample = observed_rates(METER.sample(), time.time())
        except OSError:
            sample = {}
        with traffic_lock:
            traffic = sample
        try:
            DEMO.record(sample, SCENARIOS.snapshot())
        except OSError:
            pass  # Live capture metrics are still available if history cannot be saved.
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
    # Retain a separate window of actionable records during diagnostic bursts.
    selected = []
    incidents = auxiliary = 0
    for row in reversed(result):
        if row.get("scenario") in ("offline-dataset", "detector-validation") or row.get("rule_id") in ("SURICATA-2200074", "SURICATA-2200075", "OT-COMMAND-ACCEPTED",
                                   "SURICATA-9000001", "SURICATA-9000100", "OT-LINK-RECOVERED-001"):
            if auxiliary >= 500:
                continue
            auxiliary += 1
        else:
            if incidents >= 500:
                continue
            incidents += 1
        selected.append(row)
    return selected


def follower_health(name):
    try:
        data = json.loads((Path(os.getenv('SENSOR_HEALTH_DIRECTORY', ROOT / 'health')) / (name + '-follower.json')).read_text(encoding='utf-8'))
        age = time.time() - float(data['timestamp'])
        if not 0 <= age < 10:
            return 'stale heartbeat'
        if not data.get('eve_exists'):
            return 'follower running · EVE missing'
        if not data.get('last_eve_write') or not 0 <= time.time() - data['last_eve_write'] < 90:
            return 'follower running · no recent EVE writes · sensor unconfirmed'
        return 'follower running · recent EVE writes'
    except (OSError, ValueError, KeyError, TypeError):
        return 'heartbeat unavailable'


def detector_health():
    try:
        data = json.loads((ROOT / "health/detector/status.json").read_bytes())
        if not 0 <= time.time() - float(data["timestamp"]) <= 6:
            return {"status": "stale heartbeat"}
        return {**data, "status": "connected" if data.get("connected") else "broker disconnected"}
    except (OSError, ValueError, KeyError, TypeError):
        return {"status": "heartbeat unavailable"}


def packet_ml_health():
    try:
        data = json.loads((ROOT / "health/packet-ml/status.json").read_bytes())
        now = time.time()
        if not 0 <= now - data["timestamp"] <= 10:
            return {}
        for name in ("mqtt", "dnp3"):
            model = data[name]
            model["fresh"] = 0 <= now - model.get("last_at", 0) <= 20
        return data
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def overview():
    with traffic_lock:
        rates = dict(traffic)
    rates = observed_rates(rates, time.time())
    recent = alerts()
    indexed = WAZUH.snapshot()
    matches = {}
    if indexed["status"] == "connected" and not 0 <= time.time() - (indexed.get("checked_at") or 0) <= 40:
        indexed = {**indexed, "status": "stale indexer response", "alerts": []}
    if indexed["status"] == "connected":
        for document in indexed["alerts"]:
            record = document.get("data")
            if isinstance(record, dict) and all(isinstance(record.get(k), str) and record[k]
                                                for k in ("event_id", "rule_id")):
                matches[record["event_id"], record["rule_id"]] = document.get("id")
    diagnostics, audit, incidents = [], [], []
    confirmed = []
    for row in recent or []:
        rule = row.get("rule_id")
        if isinstance(rule, str) and isinstance(row.get("event_id"), str):
            doc = matches.get((row["event_id"], rule))
            if doc:
                row["indexed_document"] = doc
                confirmed.append({"rule": rule, "event_id": row["event_id"], "document": doc,
                                  "sensor": row.get("sensor"), "local_time": row.get("timestamp"),
                                  "run_id": (row.get("evidence") or {}).get("attack_run_id") or row.get("run_id")})
        if row.get("scenario") in ("offline-dataset", "detector-validation"):
            audit.append(row)
        elif rule in ("SURICATA-2200074", "SURICATA-2200075"):
            diagnostics.append(row)
        elif rule in ("OT-COMMAND-ACCEPTED", "SURICATA-9000001", "SURICATA-9000100", "OT-LINK-RECOVERED-001"):
            audit.append(row)
        else:
            incidents.append(row)
    scenario = SCENARIOS.snapshot()
    report = None
    launch_id = scenario.get('launch_id', '')
    if launch_id and Path(launch_id).name == launch_id:
        try:
            report = json.loads((REPORTS / 'live-runs' / (launch_id + '.json')).read_text(encoding='utf-8'))
            report.pop('findings', None)
            report['wazuh_indexed'] = ('exact local event matched' if any(
                item['run_id'] == launch_id and item['rule'] in report.get('expected_rules', [])
                for item in confirmed) else 'unverified')
        except (OSError, ValueError):
            pass
    receipts = latest_receipts()
    for row in receipts.values():
        stamp = epoch(row.get('observed_at'))
        row['fresh'] = stamp is not None and quality(row, time.time() - stamp)["fresh"] and stamp <= time.time()
    try:
        containers = json.loads((ROOT / 'health' / 'containers.json').read_bytes())
    except (OSError, ValueError):
        containers = {}
    return {'containers': containers, 'traffic': rates, 'receipts': receipts, 'packet_ml': packet_ml_health(),
            'correlation': correlated_receipts(), 'alerts': recent,
            'detector': detector_health(), 'diagnostics': len(diagnostics), 'audit': len(audit),
            'confirmed': confirmed, 'incidents': incident_summary(incidents), 'demonstration': DEMO.snapshot(),
            'scenario_report': report,
            'wazuh': indexed,
            'scenario': scenario,
            'followers': {name: follower_health(name) for name in ('mqtt', 'dnp3', 'dmz')},
            'points': {'ot': 'Suricata observes DNP3 and MQTT; telemetry rules produce additional alerts.',
                       'boundary': 'Passive boundary Suricata, gateway events, and HTTP header capture; verify live sensor health.'}}


SESSIONS = Sessions("ics_ids")


def experiment_evidence(requested):
    folder = ROOT / "experiment-analysis"
    try:
        status = json.loads((folder / "status.json").read_bytes())
        online = 0 <= time.time() - float(status["timestamp"]) < 10
    except (OSError, ValueError, TypeError, KeyError):
        online = False
    files = [path for path in folder.glob("*.json") if re.fullmatch("[a-f0-9]{32}", path.stem)]
    recent = sorted(files, key=lambda path: path.stat().st_mtime, reverse=True)[:100]
    if requested and re.fullmatch("[a-f0-9]{32}", requested):
        path = folder / (requested + ".json")
        if path not in recent:
            recent.append(path)
    runs = []
    selected = None
    for path in recent:
        try:
            data = json.loads(path.read_bytes())
            if data["id"] != path.stem:
                continue
            brief = {key: data[key] for key in ("id", "started", "status", "case_id", "exclusion")}
            brief["baseline"] = (data.get("model") or {}).get("sha256")
            brief["summary"] = data["summary"]
            brief["finalized"] = data.get("finalized", False)
            runs.append(brief)
            if requested == path.stem or (not requested and (not selected or data["started"] > selected["started"])):
                selected = data
        except (OSError, ValueError, TypeError, KeyError):
            continue
    runs.sort(key=lambda run: run["started"], reverse=True)
    baseline = ((selected or {}).get("model") or {}).get("sha256")
    same_model = [run for run in runs if baseline and run["baseline"] == baseline
                  and run["finalized"] and run["status"] == "completed" and not run["exclusion"]
                  and run["summary"]["paired"] == 4]
    comparison = {key: sum(r["summary"][key] for r in same_model)
                  for key in ("paired", "rule_flags", "ml_flags", "agree")}
    comparison["run_ids"] = [r["id"] for r in same_model]
    comparison["baseline"] = baseline
    if selected:
        state = WAZUH.snapshot()
        selected["wazuh"] = dict(status=state["status"], checked_at=state["checked_at"])
        selected["events"] = correlate(ROOT / "alert.json", CONFIRMATIONS, [selected["id"]])[selected["id"]]
    return {"online": online, "runs": runs, "selected": selected, "comparison": comparison,
            "research_pdf": RESEARCH_PDF.stat().st_mtime if RESEARCH_PDF.is_file() else None}


class Handler(DemoHandler):
    def do_POST(self):
        if not request_origin(self.headers):
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Same-origin JSON request required"})
            return
        try:
            body = self.read_json(1024)
            path = urlsplit(self.path).path
            if path == "/api/login":
                requested = body.get("role")
                status = SESSIONS.login(self.client_address[0], requested, body.get("password"),
                                        {"admin": ADMIN_PASSWORD, "viewer": PASSWORD})
                if status != HTTPStatus.OK:
                    message = "Too many attempts. Try again in one minute." if status == 429 else "Sign-in failed"
                    self.send_json(status, {"error": message})
                    return
                self.send_json(HTTPStatus.OK, {"role": requested}, SESSIONS.start(requested))
                return
            if path == "/api/logout":
                self.send_json(HTTPStatus.OK, {}, SESSIONS.end(self.headers))
                return
            role = SESSIONS.role(self.headers)
            if role != "admin":
                self.send_json(HTTPStatus.FORBIDDEN if role else HTTPStatus.UNAUTHORIZED,
                               {"error": "Administrator sign-in required"})
                return
            if path == "/api/capture":
                packet_data = capture_window(ROOT / "captures", body.get("point"))
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
                self.send_header("Content-Length", str(len(packet_data)))
                self.end_headers()
                self.wfile.write(packet_data)
                return
            if path == "/api/baseline/start":
                with ACTION_LOCK:
                    if SCENARIOS.snapshot().get("status") == "running":
                        raise RuntimeError("Wait for the current run to finish")
                    result = DEMO.start_baseline()
                self.send_json(HTTPStatus.ACCEPTED, result)
                return
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown endpoint"})
        except (ValueError, TypeError) as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except RuntimeError as exc:
            self.send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
        except OSError:
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Evidence is temporarily unavailable"})

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self.send_page("ids_dashboard.html")
            return
        role = SESSIONS.role(self.headers)
        if role is None:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in to BridgeWatch"})
            return
        if path == "/api/session":
            self.send_json(HTTPStatus.OK, {"role": role})
        elif path == "/api/trace":
            trace = parse_qs(urlsplit(self.path).query).get("id", [""])[0]
            if not 0 < len(trace) <= 200:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid trace ID"})
                return
            self.send_json(HTTPStatus.OK, correlated_receipts(trace))
        elif path == "/api/overview":
            self.send_json(HTTPStatus.OK, overview())
        elif path == "/api/research-report.pdf":
            try:
                body = RESEARCH_PDF.read_bytes()
            except OSError:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Research snapshot unavailable"})
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Disposition", f'attachment; filename="{RESEARCH_PDF.name}"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/live-packets":
            self.send_json(HTTPStatus.OK, live_packets(parse_qs(urlsplit(self.path).query)))
        elif path == "/api/experiment-evidence":
            requested = parse_qs(urlsplit(self.path).query).get("id", [""])[0]
            self.send_json(HTTPStatus.OK, experiment_evidence(requested))
        else:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown endpoint"})


def main():
    if not all(map(valid_password, (PASSWORD, ADMIN_PASSWORD))) or PASSWORD == ADMIN_PASSWORD:
        raise SystemExit("Set distinct viewer and administrator passwords of at least 12 characters")
    threading.Thread(target=sample_loop, daemon=True).start()
    threading.Thread(target=WAZUH.run, daemon=True).start()
    server = ThreadingHTTPServer(('0.0.0.0', int(os.getenv('IDS_PORT', '8080'))), Handler)
    print('IDS console running; passive monitoring with authorized bounded lab scenarios', flush=True)
    server.serve_forever()


if __name__ == '__main__':
    main()
