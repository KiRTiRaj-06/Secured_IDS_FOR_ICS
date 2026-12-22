"""Exercise persistence, stale measurements and incident attribution without traffic."""
import sys
import tempfile
import unittest
import io
import json
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.demo_evidence import DemoEvidence, incident_summary, observed_rates
from src import ids_dashboard


class DemoEvidenceChecks(unittest.TestCase):
    def test_baseline_api_authorization_and_attack_exclusion(self):
        class Request:
            path = '/api/baseline/start'
            read_json = ids_dashboard.Handler.read_json
            send_json = lambda self, status, value: setattr(self, 'result', (status, value))
        with tempfile.TemporaryDirectory() as folder:
            store = DemoEvidence(folder)
            request = Request()
            body = b'{}'
            cookie = ids_dashboard.SESSIONS.start('admin').split(';', 1)[0]
            request.headers = {'Host': '127.0.0.1:8092', 'Origin': 'http://127.0.0.1:8092',
                               'Content-Type': 'application/json', 'Content-Length': str(len(body)), 'Cookie': cookie}
            with patch.object(ids_dashboard, 'DEMO', store), patch.object(ids_dashboard, 'ADMIN_PASSWORD', 'valid-admin-password'), patch.object(ids_dashboard.SCENARIOS, 'snapshot', return_value={'status': 'running'}):
                request.rfile = io.BytesIO(body)
                ids_dashboard.Handler.do_POST(request)
                self.assertEqual(request.result[0], 409)
                self.assertIsNone(store.snapshot()['baseline'])
            with patch.object(ids_dashboard, 'DEMO', store), patch.object(ids_dashboard, 'ADMIN_PASSWORD', 'valid-admin-password'), patch.object(ids_dashboard.SCENARIOS, 'snapshot', return_value={'status': 'idle'}):
                request.rfile = io.BytesIO(body)
                ids_dashboard.Handler.do_POST(request)
                self.assertEqual(request.result[0], 202)
                self.assertEqual(store.snapshot()['baseline']['status'], 'collecting')
                request.path = '/api/scenario/start'
                request.rfile = io.BytesIO(body)
                ids_dashboard.Handler.do_POST(request)
                self.assertEqual(request.result[0], 404)

    def test_baseline_survives_restart_and_rejects_overlap(self):
        with tempfile.TemporaryDirectory() as folder:
            store = DemoEvidence(folder)
            start = store.start_baseline(now=100)
            with self.assertRaises(RuntimeError):
                store.start_baseline(now=101)
            for t in range(101, 131):
                store.record({'dnp3': {'packets_per_second': 4}, 'mqtt': {'packets_per_second': 8}}, {'status': 'idle'}, now=t)
            restored = DemoEvidence(folder).snapshot()
            self.assertEqual(restored['baseline']['status'], 'complete')
            self.assertEqual(restored['baseline']['summary']['mqtt']['mean'], 8)
            self.assertIsNone(restored['baseline']['summary']['dmz']['mean'])
            self.assertEqual(len(restored['history']), 30)
            self.assertTrue((Path(folder) / (start['run_id'] + '.json')).exists())

    def test_missing_capture_is_not_zero_or_valid_baseline(self):
        stale = observed_rates({'mqtt': {'capture_files': 1, 'last_packet_epoch': 10, 'packets_per_second': 0}}, 100)
        self.assertIsNone(stale['mqtt']['packets_per_second'])
        self.assertFalse(stale['mqtt']['fresh'])
        with tempfile.TemporaryDirectory() as folder:
            store = DemoEvidence(folder)
            store.start_baseline(now=100)
            store.record(stale, {'status': 'idle'}, now=130)
            self.assertEqual(store.snapshot()['baseline']['status'], 'insufficient evidence')

    def test_running_attack_invalidates_baseline_and_restart_interrupts(self):
        with tempfile.TemporaryDirectory() as folder:
            store = DemoEvidence(folder)
            store.start_baseline(now=100)
            self.assertEqual(DemoEvidence(folder).snapshot()['baseline']['status'], 'interrupted')
            store.record({}, {'status': 'running'}, now=110)
            self.assertEqual(store.snapshot()['baseline']['status'], 'invalid: scenario running')

    def test_groups_do_not_merge_distinct_attack_runs(self):
        base = dict(timestamp='2026-12-01T12:00:00+00:00', rule_id='OT-RANGE-001',
                    sensor='python-ids', source='plc', severity='high')
        first = dict(base, evidence={'attack_run_id': 'a', 'value': 125})
        second = dict(base, evidence={'attack_run_id': 'b', 'value': 125})
        groups = incident_summary([first, first, second])
        self.assertEqual(len(groups), 2)
        self.assertEqual(sorted(g['count'] for g in groups), [1, 2])
        self.assertTrue(all(g['point'] == 'MQTT boundary' for g in groups))
        network = incident_summary([dict(base, sensor='suricata', protocol='DNP3', evidence={})])[0]
        self.assertEqual(network['correlation'], 'no exact scenario identifier')


if __name__ == '__main__':
    unittest.main()
