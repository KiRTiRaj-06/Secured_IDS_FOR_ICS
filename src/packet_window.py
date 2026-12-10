"""Export a timed window from one of the lab's rotating tcpdump sensors."""
import struct
import threading
import time

CAPTURE_LOCK = threading.Lock()
FORMATS = {
    bytes.fromhex('d4c3b2a1'): ('<', 10**6),
    bytes.fromhex('a1b2c3d4'): ('>', 10**6),
    bytes.fromhex('4d3cb2a1'): ('<', 10**9),
    bytes.fromhex('a1b23c4d'): ('>', 10**9),
}


def capture_window(folder, point):
    if point not in ('mqtt', 'dmz', 'dnp3'):
        raise ValueError('Select a capture point')
    if not CAPTURE_LOCK.acquire(blocking=False):
        raise RuntimeError('Another capture is in progress')
    try:
        start = time.time()
        stop = start + 10
        time.sleep(10.2)
        rows = []
        size = 0
        header = None
        for path in folder.glob(point + '.pcap[0-9]'):
            if path.stat().st_mtime < start - 2:
                continue
            with path.open('rb') as stream:
                limit = path.stat().st_size
                candidate = stream.read(24)
                if len(candidate) != 24 or candidate[:4] not in FORMATS:
                    continue
                endian, scale = FORMATS[candidate[:4]]
                while stream.tell() + 16 <= limit:
                    record = stream.read(16)
                    if len(record) < 16:
                        break
                    sec, subsec, count, _ = struct.unpack(endian + 'IIII', record)
                    if count > 262144 or stream.tell() + count > limit:
                        break
                    at = sec + subsec / scale
                    if start <= at <= stop:
                        if header and header != candidate:
                            raise RuntimeError('Capture format changed. Repeat the capture.')
                        header = candidate
                        size += 16 + count
                        if size > 8 * 1024 * 1024 or len(rows) >= 50000:
                            raise RuntimeError('Capture exceeds the console export limit. Use the rolling PCAP files.')
                        data = stream.read(count)
                        if len(data) != count:
                            break
                        rows.append((at, record + data))
                    else:
                        stream.seek(count, 1)
        if not rows:
            raise RuntimeError('No packets observed in ten seconds. Check sensor health and traffic at this point.')
        rows.sort(key=lambda item: item[0])
        return header + b''.join(record for _, record in rows)
    finally:
        CAPTURE_LOCK.release()
