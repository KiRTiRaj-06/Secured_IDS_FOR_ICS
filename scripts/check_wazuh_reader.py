"""Exercise indexer query construction and safe degraded behavior without Wazuh."""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.wazuh_reader import WazuhReader


class Response:
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def read(self, limit):
        return json.dumps({'hits': {'hits': [{'_id': '1', '_source': {
            'timestamp': '2026-11-27', 'rule': {'level': 10}, 'data': {'rule_id': 'OT-RANGE-001'}}}]}}).encode()


class ReaderChecks(unittest.TestCase):
    def test_disabled_and_invalid_settings(self):
        reader = WazuhReader()
        reader.url = ''
        reader.poll()
        self.assertEqual(reader.snapshot()['status'], 'not configured')
        reader.url = 'http://example.test'
        reader.password = 'secret'
        reader.poll()
        self.assertNotIn('secret', str(reader.snapshot()))
        self.assertIn('unavailable', reader.snapshot()['status'])

    def test_search_uses_tls_and_bounded_project_filter(self):
        reader = WazuhReader()
        reader.url, reader.user, reader.password, reader.ca = 'https://example.test:9200', 'user', 'password', 'ca.pem'
        class Opener:
            def open(self, request, timeout):
                self_test.assertEqual(timeout, 5)
                self_test.assertEqual(request.full_url, 'https://example.test:9200/wazuh-alerts-*/_search')
                query = json.loads(request.data)
                self_test.assertEqual(query['size'], 50)
                self_test.assertEqual(query['query']['bool']['filter'][0], {'term': {'rule.groups': 'ics_ids'}})
                return Response()
        self_test = self
        with patch('src.wazuh_reader.ssl.create_default_context') as tls, patch('src.wazuh_reader.urllib.request.build_opener', return_value=Opener()):
            result = reader.query()
        tls.assert_called_once_with(cafile='ca.pem')
        self.assertEqual(result['status'], 'connected')
        self.assertEqual(result['alerts'][0]['data']['rule_id'], 'OT-RANGE-001')
        self.assertNotIn('password', str(result))


if __name__ == '__main__':
    unittest.main()
