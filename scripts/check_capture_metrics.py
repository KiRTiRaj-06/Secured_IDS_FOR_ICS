"""Check incremental counts, partial records and capture truncation."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.capture_metrics import CaptureMeter
from src.lab_scenarios import crc


class CaptureChecks(unittest.TestCase):
    def test_crc_known_vector(self):
        # CRC-16/DNP check value for the standard ASCII check string.
        self.assertEqual(crc(b'123456789'), b'\x82\xea')

    def test_incremental_capture(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'mqtt.pcap0'
            header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 276)
            packet = struct.pack('<IIII', 100, 0, 4, 100) + b'data'
            path.write_bytes(header + packet)
            meter = CaptureMeter(folder)
            meter.previous -= 2
            self.assertIsNone(meter.sample()['mqtt']['packets_per_second'])
            with path.open('ab') as stream:
                stream.write(packet + packet[:10])
            meter.previous -= 2
            result = meter.sample()['mqtt']
            self.assertGreater(result['packets_per_second'], 0)
            self.assertEqual(meter.positions[str(path)][1], 64)
            with path.open('ab') as stream:
                stream.write(packet[10:])
            meter.previous -= 2
            self.assertGreater(meter.sample()['mqtt']['packets_per_second'], 0)
            path.write_bytes(header)
            meter.previous -= 2
            self.assertEqual(meter.sample()['mqtt']['packets_per_second'], 0)


if __name__ == '__main__':
    unittest.main()
