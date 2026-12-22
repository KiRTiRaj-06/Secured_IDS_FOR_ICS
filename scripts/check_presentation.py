"""Check presentation evidence and process-stream isolation without a broker."""
import importlib
from datetime import datetime, timezone
from unittest.mock import patch
import json
import sys
import threading
import unittest
import urllib.error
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
                sequence=1, timestamp=datetime.now(timezone.utc).isoformat(), point='tank_level_pct',
                process_session=1234, process_sequence=1, trace_id='presentation:1',
                sample_time=datetime.now(timezone.utc).isoformat())).encode())
            with patch.object(hmi, 'receipt'):
                hmi.on_message(None, None, packet)
        server = ThreadingHTTPServer(('127.0.0.1', 0), hmi.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        cookie = hmi.SESSIONS.start("viewer").split(";", 1)[0]
        base = f'http://127.0.0.1:{server.server_port}'
        def read(path):
            request = urllib.request.Request(base + path, headers={"Cookie": cookie})
            with urllib.request.urlopen(request, timeout=3) as result:
                return result.read()
        try:
            with self.assertRaises(urllib.error.HTTPError) as guest:
                urllib.request.urlopen(base + '/api/overview', timeout=3)
            self.assertEqual(guest.exception.code, 401)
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
