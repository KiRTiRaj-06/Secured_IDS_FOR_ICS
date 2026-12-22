"""Check logical PLC isolation and teaching-signal boundaries without networking."""
import importlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.training_assets import ASSETS, ASSET_BY_ID, training_signals, stream_key
from src.demo_evidence import incident_summary
from src.scenario_controller import ScenarioController
from src import it_ot_gateway as gateway
from src import hmi_server as hmi


class TrainingAssetsChecks(unittest.TestCase):
    def test_unique_field_mapping_and_bounded_signals(self):
        indices = [a[k] for a in ASSETS for k in ('value_index', 'sequence_index')]
        self.assertEqual(len(indices), len(set(indices)))
        for tick in range(1000):
            self.assertTrue(all(0 <= v <= 100 for v in training_signals(tick).values()))

    def test_hmi_gateway_and_receipts_keep_assets_separate(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {'FLOW_DIRECTORY': folder}):
            for i, asset in enumerate(ASSETS):
                event = {'source': 'dnp3-outstation', 'asset_id': asset['asset_id'],
                         'process_session': 9, 'process_sequence': 1,
                         'sample_time': datetime.now(timezone.utc).isoformat(),
                         'timestamp': datetime.now(timezone.utc).isoformat(),
                         'point': asset['point'], 'value': 40+i, 'sequence': 1, 'trace_id': 'test:'+str(i)}
                packet = SimpleNamespace(payload=json.dumps(event).encode())
                hmi.on_message(None, None, packet)
                gateway.record_mqtt(None, None, packet)
            for i, asset in enumerate(ASSETS):
                key = stream_key({'source': 'dnp3-outstation', 'asset_id': asset['asset_id']})
                self.assertEqual(gateway.telemetry[key]['value'], 40+i)
                self.assertEqual(hmi.telemetry_by_source[key]['value'], 40+i)
            self.assertEqual(len(list(Path(folder).glob('L35*'))), 3)

    def test_detector_and_incidents_do_not_merge_assets(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {
            'IDS_POLICY_PATH': str(ROOT / 'config/ids-policy.json'),
            'MODEL_PATH': str(Path(folder)/'absent.joblib')}):
            detector = importlib.import_module('src.detector')
            path = Path(folder) / 'alerts.jsonl'
            with patch('builtins.print'), patch.object(detector, 'ALERT_PATH', path), patch.object(detector, 'JOURNAL', Path(folder)/'decisions.jsonl'):
                for asset in ASSETS:
                    event = {'source': 'test', 'run_id': 'isolation-test', 'asset_id': asset['asset_id'],
                             'timestamp': datetime.now(timezone.utc).isoformat(), 'point': asset['point'], 'value': 125, 'sequence': 1}
                    detector.on_message(None, None, SimpleNamespace(payload=json.dumps(event).encode()))
            alerts = [json.loads(line) for line in path.read_text().splitlines()]
            ranges = [a for a in alerts if a['rule_id'] == 'OT-RANGE-001']
            self.assertEqual({a['asset_id'] for a in ranges}, set(ASSET_BY_ID))
            self.assertFalse(any(a['rule_id'] == 'OT-REPLAY-001' for a in alerts))
            self.assertEqual(len(incident_summary(ranges)), 3)

    def test_secured_telemetry_binds_source_to_the_topic(self):
        from src.mqtt_security import telemetry

        event = {"source": "dnp3-outstation", "asset_id": "PLC-T01", "value": 42, "sequence": 1, "point": "tank_level_pct"}
        packet = json.dumps(event).encode()
        with patch.dict(os.environ, {"MQTT_TLS_DIR": "/run/mqtt"}):
            self.assertEqual(telemetry(packet, "ot/lab/telemetry/historian"), event)
            with self.assertRaises(ValueError):
                telemetry(packet, "ot/lab/telemetry/simulated")
            with self.assertRaises(ValueError):
                telemetry(json.dumps({**event, "asset_id": []}).encode(), "ot/lab/telemetry/historian")

    def test_scenario_target_is_allowlisted(self):
        controller = ScenarioController()
        with self.assertRaises(ValueError):
            controller.start('fdi', 'external-device')
        with patch('src.scenario_controller.subprocess.Popen') as proc, patch('src.scenario_controller.threading.Thread'):
            result = controller.start('fdi', 'PLC-P01')
            self.assertEqual(result['asset_id'], 'PLC-P01')
            self.assertEqual(proc.call_args.kwargs['env']['LAB_ASSET_ID'], 'PLC-P01')


if __name__ == '__main__':
    unittest.main()
