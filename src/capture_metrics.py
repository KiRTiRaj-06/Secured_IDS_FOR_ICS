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
                    stat = path.stat()
                    key = str(path)
                    inode, position = self.positions.get(key, (stat.st_ino, 24))
                    if stat.st_ino != inode or stat.st_size < position:
                        position = 24
                    with path.open('rb') as stream:
                        magic = stream.read(4)
                        if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'):
                            endian = '<'
                        elif magic in (b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
                            endian = '>'
                        else:
                            continue
                        stream.seek(position)
                        while True:
                            header = stream.read(16)
                            if len(header) != 16:
                                break
                            sec, subsec, captured, length = struct.unpack(endian + 'IIII', header)
                            if captured > 262144 or stream.tell() + captured > stat.st_size:
                                break
                            stream.seek(captured, 1)
                            position = stream.tell()
                            count += 1
                            octets += length
                            newest = max(newest or 0, sec)
                    self.positions[key] = (stat.st_ino, position)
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
