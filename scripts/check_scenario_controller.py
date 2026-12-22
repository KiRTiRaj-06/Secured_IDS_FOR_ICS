"""Scenario safety checks without launching network traffic."""
import io
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.scenario_controller import ScenarioController
from src import ids_dashboard


class ScenarioChecks(unittest.TestCase):
    def test_allowlist_single_run_and_cancel(self):
        controller = ScenarioController()
        with self.assertRaises(ValueError):
            controller.start('outside-target')
        proc = SimpleNamespace(terminate=lambda: None)
        with patch('src.scenario_controller.subprocess.Popen', return_value=proc) as popen, patch('src.scenario_controller.threading.Thread'):
            result = controller.start('fdi')
            self.assertEqual(result['status'], 'running')
            self.assertEqual(popen.call_args.args[0][-2:], ['--scenario', 'fdi'])
            self.assertNotIn('WAZUH_INDEXER_PASSWORD', popen.call_args.kwargs['env'])
            self.assertEqual(popen.call_args.kwargs['env']['LAB_RUN_ID'], result['launch_id'])
            with self.assertRaises(RuntimeError):
                controller.start('replay')
            self.assertTrue(controller.cancel()['cancelling'])

    def test_reject_cross_origin_and_bad_admin(self):
        class Fake:
            path = "/api/scenario/start"
            read_json = ids_dashboard.Handler.read_json
            send_json = lambda self, code, payload: setattr(self, 'result', (code, payload))
        old = ids_dashboard.ADMIN_PASSWORD
        ids_dashboard.ADMIN_PASSWORD = 'valid-admin-password'
        try:
            fake = Fake()
            fake.headers = {'Host': '127.0.0.1:8092', 'Origin': 'http://attacker.test',
                            'Content-Type': 'application/json'}
            ids_dashboard.Handler.do_POST(fake)
            self.assertEqual(fake.result[0], 403)
            body = json.dumps({'admin_password':'wrong', 'scenario':'fdi'}).encode()
            fake.headers = {'Host': '127.0.0.1:8092', 'Origin': 'http://127.0.0.1:8092',
                            'Content-Type': 'application/json', 'Content-Length': str(len(body))}
            fake.rfile = io.BytesIO(body)
            ids_dashboard.Handler.do_POST(fake)
            self.assertEqual(fake.result[0], 401)
        finally:
            ids_dashboard.ADMIN_PASSWORD = old


if __name__ == '__main__':
    unittest.main()
