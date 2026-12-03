"""Bounded protocol/API scenarios, restricted to fixed private lab services."""
import argparse
import json
import os
import socket
import struct
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

FUNCTIONS = {'dnp3-cold': (13, 'SURICATA-9000013'),
             'dnp3-warm': (14, 'SURICATA-9000014'),
             'dnp3-write': (2, 'SURICATA-9000015'),
             'dnp3-select': (3, 'SURICATA-9000016'),
             'dnp3-operate': (4, 'SURICATA-9000017')}


def crc(data):
    """DNP3 reflected CRC16, complemented; wire order is little endian."""
    result = 0
    for byte in data:
        result ^= byte
        for _ in range(8):
            result = (result >> 1) ^ (0xa6bc if result & 1 else 0)
    return struct.pack('<H', result ^ 0xffff)


def frame(function, sequence=0):
    # Single-fragment request, outstation 1, master 2. No control objects:
    # proves request visibility; not successful operation of a physical output.
    payload = bytes([0xc0 | (sequence & 63), 0xc0 | (sequence & 15), function])
    header = b'\x05\x64' + bytes([5 + len(payload), 0xc4]) + struct.pack('<HH', 1, 2)
    return header + crc(header) + payload + crc(payload)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scenario', choices=[*FUNCTIONS, 'dnp3-flood', 'api-scrape', 'api-rate', 'login'], required=True)
    args = parser.parse_args()
    run_id = os.getenv('LAB_RUN_ID') or args.scenario + '-' + uuid4().hex[:8]
    alerts = Path('/var/log/ics-ids/alerts.jsonl')
    offset = alerts.stat().st_size if alerts.exists() else 0
    result = {'run_id': run_id, 'scenario': args.scenario,
              'started_at': datetime.now(timezone.utc).isoformat(), 'status': 'running'}
    expected = set()
    statuses = Counter()
    try:
        if args.scenario.startswith('dnp3'):
            function, signature = FUNCTIONS.get(args.scenario, (1, 'SURICATA-9000021'))
            expected = {signature, 'OT-DNP3-UNAUTHORIZED-SOURCE-001'}
            count = 120 if args.scenario == 'dnp3-flood' else 1
            for i in range(count):
                with socket.create_connection(('dnp3-tap', 20000), timeout=3) as channel:
                    channel.settimeout(.1)
                    channel.sendall(frame(function, i))
                    time.sleep(.005 if count > 1 else .5)
            result['requests_sent'] = count
            result['note'] = 'Function request observed; command execution/restart is not asserted.'
        else:
            expected = {'login': {'OT-DASH-AUTH-BRUTEFORCE-001'},
                        'api-scrape': {'OT-DMZ-API-SCRAPING-001'},
                        'api-rate': {'OT-DMZ-API-RATE-001'}}[args.scenario]
            count = {'login': 6, 'api-scrape': 55, 'api-rate': 125}[args.scenario]
            for _ in range(count):
                body = json.dumps({'username': 'lab-invalid-user', 'password': uuid4().hex}).encode() if args.scenario == 'login' else None
                request = urllib.request.Request('http://it-ot-gateway:8080/api/' + ('login' if body else 'telemetry'),
                    data=body, headers={'Content-Type': 'application/json'})
                try:
                    with urllib.request.urlopen(request, timeout=3) as response:
                        statuses[str(response.status)] += 1
                except urllib.error.HTTPError as response:
                    statuses[str(response.code)] += 1
                    response.close()
            result['http_statuses'] = dict(statuses)
        time.sleep(3)  # Allow the sensor follower to forward real engine findings.
        findings = []
        if alerts.exists():
            with alerts.open('rb') as stream:
                stream.seek(offset)
                for line in stream:
                    try:
                        row = json.loads(line)
                        if row.get('rule_id') in expected:
                            findings.append(row)
                    except ValueError:
                        continue
        primary = signature if args.scenario.startswith('dnp3') else next(iter(expected))
        observed = {row['rule_id'] for row in findings}
        result.update(status='completed', expected_rules=sorted(expected), primary_rule=primary,
                      observed_rules=sorted({row['rule_id'] for row in findings}),
                      correlation='local file offset and scenario time window; concurrent tests may overlap',
                      local_detection=primary in observed, findings=findings,
                      wazuh_indexed='unverified')
    except Exception as exc:
        result.update(status='failed', error=str(exc))
    finally:
        result['ended_at'] = datetime.now(timezone.utc).isoformat()
        folder = Path('/reports/live-runs')
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f'{run_id}.json'
        path.write_text(json.dumps(result, indent=2), encoding='utf-8')
        print(json.dumps({key: value for key, value in result.items() if key != 'findings'}), flush=True)
    if result['status'] == 'failed':
        raise SystemExit(1)


if __name__ == '__main__':
    main()
