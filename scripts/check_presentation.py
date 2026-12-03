"""Check presentation evidence and process-stream isolation without a broker."""
import importlib
import json
import sys
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
hmi = importlib.import_module('src.hmi_server')


class PresentationChecks(unittest.TestCase):
    def test_freshness_and_process_isolation(self):
        for source, value in [('process-simulator', 42), ('dnp3-outstation', 75)]:
            packet = SimpleNamespace(payload=json.dumps(dict(source=source, value=value,
                sequence=1, timestamp='2026-11-16T00:00:00Z')).encode())
            hmi.on_message(None, None, packet)
        server = ThreadingHTTPServer(('127.0.0.1', 0), hmi.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def read(path):
            with urllib.request.urlopen(f'http://127.0.0.1:{server.server_port}{path}', timeout=3) as result:
                return result.read()
        try:
            self.assertEqual(json.loads(read('/api/state'))['value'], 42)
            overview = json.loads(read('/api/overview'))
            self.assertTrue(overview['telemetry']['process-simulator']['fresh'])
            hmi.received_at['process-simulator'] -= 11
            self.assertFalse(json.loads(read('/api/overview'))['telemetry']['process-simulator']['fresh'])
            page = read('/demo').decode()
            self.assertIn('Guided demonstration', page)
            self.assertIn('not a packet capture at every level', page)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

if __name__ == '__main__':
    unittest.main()
