"""Follow the master-facing half of the existing tcpdump 'any' capture."""
import io
import socket
import struct
import time
from collections import deque
from pathlib import Path

from .packet_window import FORMATS


def capture_records(path, positions, started):
    with path.open("rb") as stream:
        header = stream.read(24)
        if len(header) != 24 or header[:4] not in FORMATS:
            return
        endian, scale = FORMATS[header[:4]]
        if struct.unpack_from(endian + "I", header, 20)[0] != 276:
            raise ValueError("DNP3 capture requires Linux cooked v2 (tcpdump -i any)")
        # A ring slot may be overwritten with the same inode.
        first = stream.read(16)
        if len(first) != 16:
            return
        previous, offset = positions.get(path, (None, 24))
        start = offset if previous == first else 24
        stream.seek(start)
        stream = io.BytesIO(stream.read(6 * 1024**2))
        while True:
            record = stream.read(16)
            if len(record) != 16:
                break
            sec, fraction, size, original = struct.unpack(endian + "IIII", record)
            if size > 262144:
                raise ValueError("Invalid capture length")
            packet = stream.read(size)
            if len(packet) != size:
                break
            positions[path] = first, start + stream.tell()
            at = sec * 1_000_000 + fraction * 1_000_000 // scale
            if at >= started and original == size:
                yield at, packet


def segment(packet):
    if len(packet) < 60 or packet[:2] != b"\x08\x00" or packet[29] != 6:
        return
    tcp = 20 + (packet[20] & 15) * 4
    if tcp < 40 or tcp + 20 > len(packet):
        return
    src, dst, sequence = struct.unpack_from("!HHI", packet, tcp)
    master = dst == 20000
    # Incoming requests and outgoing responses on the relay. Exclude its
    # second connection to the outstation, which carries the same frames.
    if not ((master and packet[10] == 0) or (src == 20000 and packet[10] == 4)):
        return
    start = tcp + (packet[tcp + 12] >> 4) * 4
    end = 20 + int.from_bytes(packet[22:24], "big")
    if start < tcp + 20 or not start < end <= len(packet):
        return
    source, target = socket.inet_ntoa(packet[32:36]), socket.inet_ntoa(packet[36:40])
    key = (source, src, target) if master else (target, dst, source)
    return key, master, sequence, packet[start:end]


class Flow:
    def __init__(self):
        self.streams = {}
        self.frames = deque(maxlen=4096)
        self.last_score = 0
        self.updated = 0

    def receive(self, at, master, sequence, payload):
        expected, buffered = self.streams.get(master, (sequence, b""))
        offset = (sequence - expected + 2**31) % 2**32 - 2**31
        if offset < 0:
            payload = payload[-offset:]
            if not payload:
                return
        elif offset:
            buffered = b""
        data = buffered + payload
        expected = ((sequence if offset > 0 else expected) + len(payload)) % 2**32
        self.updated = at
        while len(data) >= 3:
            if not data.startswith(b"\x05\x64") or data[2] < 5:
                index = data.find(b"\x05\x64", 1)
                data = data[index:] if index >= 0 else data[-1:]
                continue
            size = data[2] - 5
            wire = 10 + size + 2 * ((size + 15) // 16)
            if len(data) < wire:
                break
            frame, data = data[:wire], data[wire:]
            # Only complete, single-transport-segment application fragments.
            if size < (3 if master else 5) or frame[10] & 0xc0 != 0xc0:
                continue
            trouble = int(not master and bool(frame[13] & 0x40))
            self.frames.append((at, master, wire - 10, frame[12], trouble))
        self.streams[master] = expected, data

    def ready(self):
        while self.frames and self.updated - self.frames[0][0] > 120_000_000:
            self.frames.popleft()
        if len(self.frames) < 2 or self.updated - self.last_score < 5_000_000:
            return False
        if self.frames[-1][0] <= self.frames[0][0] or len({f[1] for f in self.frames}) < 2:
            return False
        self.last_score = self.updated
        return True


class Capture:
    def __init__(self):
        self.started = time.time_ns() // 1000
        self.positions = {}
        self.flows = {}

    def poll(self):
        files = Path("/captures").glob("dnp3.pcap[0-9]")
        for path in sorted(files, key=lambda p: p.stat().st_mtime_ns):
            for at, packet in capture_records(path, self.positions, self.started):
                item = segment(packet)
                if item:
                    key, master, sequence, payload = item
                    if key not in self.flows and len(self.flows) >= 128:
                        continue
                    flow = self.flows.setdefault(key, Flow())
                    flow.receive(at, master, sequence, payload)
        now = time.time_ns() // 1000
        for key, flow in list(self.flows.items()):
            if now - flow.updated > 120_000_000:
                del self.flows[key]
            elif flow.ready():
                yield key, flow.frames
