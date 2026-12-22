"""Incremental classic-PCAP counters for the lab's bounded rolling captures."""
import struct
import threading
import time
from pathlib import Path


class CaptureMeter:
    def __init__(self, folder='/var/log/ics-ids/captures'):
        self.folder = Path(folder)
        self.positions = {}
        self.previous = time.monotonic()
        self.last = {}
        self.lock = threading.Lock()

    def sample(self):
        with self.lock:
            now = time.monotonic()
            elapsed = now - self.previous
            if elapsed < 1:
                return self.last
            result = {}
            for protocol in ('dnp3', 'mqtt', 'dmz'):
                count = octets = 0
                newest = None
                files = list(self.folder.glob(protocol + '.pcap*'))
                initial = not any(str(p) in self.positions for p in files)
                for path in files:
                    try:
                        stat = path.stat()
                        key = str(path)
                        inode, position = self.positions.get(key, (stat.st_ino, 24))
                        if stat.st_ino != inode or stat.st_size < position:
                            position = 24
                        with path.open('rb') as stream:
                            magic = stream.read(4)
                            stream.seek(position)
                            data = stream.read(8 * 1024**2)
                    except OSError:
                        continue
                    if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'):
                        header = struct.Struct('<IIII')
                    elif magic in (b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
                        header = struct.Struct('>IIII')
                    else:
                        continue
                    offset = 0
                    while offset + header.size <= len(data):
                        sec, _, captured, length = header.unpack_from(data, offset)
                        end = offset + header.size + captured
                        if captured > 262144 or end > len(data):
                            break
                        offset = end
                        count += 1
                        octets += length
                        newest = max(newest or 0, sec)
                    self.positions[key] = (stat.st_ino, position + offset)
                previous_time = self.last.get(protocol, {}).get('last_packet_epoch')
                result[protocol] = {'packets_per_second': None if initial else round(count / elapsed, 1),
                                    'bytes_per_second': None if initial else round(octets / elapsed),
                                    'last_packet_epoch': newest or previous_time,
                                    'capture_files': len(files),
                                    'note': 'interface observations; first sample establishes baseline'}
            self.previous = now
            self.last = result
            return result


meter = CaptureMeter()
