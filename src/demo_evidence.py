"""Persistent presentation measurements and bounded incident summaries.

Capture freshness describes observed traffic, never sensor process health.
"""
import copy
import hashlib
import json
import math
import threading
import time
from datetime import datetime
from pathlib import Path
from uuid import uuid4

PROTOCOLS = ('dnp3', 'mqtt', 'dmz')


def epoch(value):
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()
    except (ValueError, TypeError, AttributeError):
        return None


def observed_rates(rates, now):
    result = copy.deepcopy(rates)
    for name in PROTOCOLS:
        sample = result.setdefault(name, {})
        stamp = sample.get('last_packet_epoch')
        age = now - stamp if isinstance(stamp, (int, float)) else None
        fresh = bool(sample.get('capture_files')) and age is not None and 0 <= age <= 15
        sample['monitor_status'] = 'recent packets observed' if fresh else 'no recent packet evidence'
        sample['packet_age_seconds'] = round(age, 1) if age is not None else None
        sample['fresh'] = fresh
        if not fresh:
            sample.update(packets_per_second=None, bytes_per_second=None)
    return result


class DemoEvidence:
    """One bounded history and an archived, server-side 30 second baseline."""
    def __init__(self, folder):
        self.folder = Path(folder)
        self.lock = threading.RLock()
        self.state = {'baseline': None, 'history': []}
        try:
            saved = json.loads((self.folder / 'state.json').read_text(encoding='utf-8'))
            if isinstance(saved, dict) and isinstance(saved.get('history'), list):
                self.state = saved
                if (saved.get('baseline') or {}).get('status') == 'collecting':
                    saved['baseline']['status'] = 'interrupted'
        except (OSError, ValueError):
            pass

    def save(self):
        self.folder.mkdir(parents=True, exist_ok=True)
        temporary = self.folder / 'state.tmp'
        temporary.write_text(json.dumps(self.state), encoding='utf-8')
        temporary.replace(self.folder / 'state.json')

    def start_baseline(self, now=None):
        now = time.time() if now is None else now
        with self.lock:
            if (self.state.get('baseline') or {}).get('status') == 'collecting':
                raise RuntimeError('A baseline is already being recorded')
            previous = self.state['baseline']
            self.state['baseline'] = dict(run_id='baseline-' + uuid4().hex[:12],
                status='collecting', started_at=now, ends_at=now + 30, samples=[])
            try:
                self.save()
            except OSError:
                self.state['baseline'] = previous
                raise
            return self.snapshot()['baseline']

    def record(self, rates, scenario, now=None):
        now = time.time() if now is None else now
        with self.lock:
            row = {'timestamp': now, 'rates': {}, 'scenario': scenario.get('scenario'),
                   'execution': scenario.get('status'), 'run_id': scenario.get('launch_id')}
            for name in PROTOCOLS:
                value = rates.get(name, {}).get('packets_per_second')
                row['rates'][name] = value if isinstance(value, (int, float)) and math.isfinite(value) else None
            self.state['history'] = (self.state['history'] + [row])[-300:]
            baseline = self.state.get('baseline')
            if baseline and baseline['status'] == 'collecting':
                if scenario.get('status') == 'running':
                    baseline['status'] = 'invalid: scenario running'
                elif now <= baseline['ends_at']:
                    baseline['samples'].append(row)
                if now >= baseline['ends_at'] and baseline['status'] == 'collecting':
                    summary = {}
                    for name in PROTOCOLS:
                        values = [s['rates'][name] for s in baseline['samples'] if s['rates'][name] is not None]
                        summary[name] = {'samples': len(values),
                            'mean': round(sum(values) / len(values), 2) if len(values) >= 10 else None}
                    baseline['summary'] = summary
                    baseline['status'] = 'complete' if all(summary[n]['mean'] is not None for n in ('dnp3', 'mqtt')) else 'insufficient evidence'
                    self.folder.mkdir(parents=True, exist_ok=True)
                    (self.folder / (baseline['run_id'] + '.json')).write_text(json.dumps(baseline, indent=2), encoding='utf-8')
            self.save()

    def snapshot(self):
        with self.lock:
            return copy.deepcopy(self.state)


def incident_summary(alerts):
    """Group by source, rule, run and minute; retain the actual newest evidence."""
    groups = {}
    for alert in alerts or []:
        evidence = alert.get('evidence') or {}
        rule = str(alert.get('rule_id') or 'unknown')
        sensor = str(alert.get('sensor') or '')
        protocol = str(alert.get('protocol') or '').upper()
        if sensor == 'python-ids' or 'MQTT' in rule or protocol == 'MQTT':
            point = 'MQTT boundary'
        elif 'DNP3' in rule or protocol == 'DNP3':
            point = 'DNP3 boundary'
        elif rule.startswith(('OT-DMZ', 'OT-DASH')) or sensor == 'suricata-dmz':
            point = 'Gateway application'
        else:
            signature = str(evidence.get('signature') or '').upper()
            point = 'DNP3 boundary' if 'DNP3' in signature else 'MQTT boundary' if 'MQTT' in signature else 'Other'
        run_id = evidence.get('attack_run_id') or alert.get('run_id')
        stamp = epoch(alert.get('timestamp'))
        key = (point, sensor, rule, str(alert.get('source')), str(alert.get('destination')),
               str(alert.get('asset_id')), str(run_id), int((stamp or 0) // 60))
        if key not in groups:
            groups[key] = dict(id=hashlib.sha256(repr(key).encode()).hexdigest()[:16],
                point=point, rule_id=rule, severity=alert.get('severity'), sensor=sensor,
                asset_id=alert.get('asset_id'),
                source=alert.get('source'), destination=alert.get('destination'), protocol=protocol,
                run_id=run_id, correlation='identifier match available' if run_id else 'no exact scenario identifier',
                first_seen=alert.get('timestamp'), last_seen=alert.get('timestamp'), count=0,
                explanation=evidence.get('reason') or evidence.get('signature') or rule,
                evidence=alert)
        group = groups[key]
        group['count'] += 1
        if stamp is not None:
            if stamp < (epoch(group['first_seen']) or stamp):
                group['first_seen'] = alert['timestamp']
            if stamp > (epoch(group['last_seen']) or 0):
                group['last_seen'] = alert['timestamp']
                group['evidence'] = alert
    return sorted(groups.values(), key=lambda g: epoch(g['last_seen']) or 0, reverse=True)
