"""Exercise indexer query construction and safe degraded behavior without Wazuh."""
import json
import hashlib
import ssl
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.wazuh_reader import PinnedIndexerConnection, WazuhReader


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
        with patch.dict('os.environ', clear=True):
            reader = WazuhReader()
        reader.url, reader.user, reader.password, reader.ca = 'https://example.test:9200', 'user', 'password', 'ca.pem'
        class Opener:
            def open(self, request, timeout):
                self_test.assertEqual(timeout, 5)
                self_test.assertEqual(request.full_url, 'https://example.test:9200/wazuh-alerts-*/_search')
                query = json.loads(request.data)
                self_test.assertEqual(query['size'], 50)
                self_test.assertEqual(query['query']['bool']['filter'][0], {'term': {'rule.groups': 'ics_ids'}})
                self_test.assertEqual(query['sort'], [{'timestamp': {'order': 'desc'}}])
                return Response()
        self_test = self
        with patch('src.wazuh_reader.ssl.create_default_context') as tls, patch('src.wazuh_reader.urllib.request.build_opener', return_value=Opener()):
            result = reader.query()
        tls.assert_called_once_with(cafile='ca.pem')
        self.assertEqual(result['status'], 'connected')
        self.assertEqual(result['alerts'][0]['data']['rule_id'], 'OT-RANGE-001')
        self.assertNotIn('password', str(result))

    def test_pinned_connection_checks_tls_name_and_certificate(self):
        certificate = b'indexer certificate'
        fingerprint = hashlib.sha256(certificate).hexdigest()
        context = ssl.create_default_context()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

        for expected in (fingerprint, '0' * 64):
            with self.subTest(matches=expected == fingerprint):
                raw_socket = Mock()
                tls_socket = Mock()
                tls_socket.getpeercert.return_value = certificate
                connection = PinnedIndexerConnection('192.168.246.130:9200',
                    context=context, tls_name='127.0.0.1', fingerprint=expected)

                def connect_raw(instance):
                    instance.sock = raw_socket

                with patch('src.wazuh_reader.http.client.HTTPConnection.connect',
                           autospec=True, side_effect=connect_raw), \
                     patch.object(context, 'wrap_socket', return_value=tls_socket) as wrap:
                    if expected == fingerprint:
                        connection.connect()
                        self.assertIs(connection.sock, tls_socket)
                    else:
                        with self.assertRaises(ssl.SSLCertVerificationError):
                            connection.connect()
                        tls_socket.close.assert_called_once()
                wrap.assert_called_once_with(raw_socket, server_hostname='127.0.0.1')

if __name__ == '__main__':
    unittest.main()
