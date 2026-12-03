"""Check trace correlation does not combine receipts from different messages."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.flow_evidence import correlated_receipts, receipt


class FlowEvidenceChecks(unittest.TestCase):
    def test_matching_and_pending(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {'FLOW_DIRECTORY': folder}):
            first = {'trace_id': 'run:1', 'value': 42}
            second = {'trace_id': 'run:2', 'value': 43}
            receipt('L3-mqtt-publish', first)
            receipt('L2-hmi-receive', first)
            receipt('L35-dmz-receive', first)
            receipt('L3-mqtt-publish', second)
            receipt('L2-hmi-receive', second)
            result = correlated_receipts()
            self.assertEqual(result['trace_id'], 'run:2')
            self.assertEqual(result['stages']['L2-hmi-receive']['value'], 43)
            self.assertIsNone(result['stages']['L35-dmz-receive'])
            self.assertIsNone(result['stages']['L4-dashboard-api'])
            receipt('L35-dmz-receive', second)
            self.assertEqual(correlated_receipts()['stages']['L35-dmz-receive']['trace_id'], 'run:2')


if __name__ == '__main__':
    unittest.main()
