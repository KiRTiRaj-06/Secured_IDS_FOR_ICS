"""Score complete live DNP3 windows and record passive observations locally."""
import hashlib
import io
import json
import math
import time
import warnings
from collections import deque
from pathlib import Path

import joblib
import pandas as pd
from sklearn.exceptions import InconsistentVersionWarning

from .alert_store import append_bounded
from .dnp3_capture import Flow, capture_records, segment
from .packet_features import dnp3_features


WINDOW_SECONDS = 15
WIDTH_US = WINDOW_SECONDS * 1_000_000
MAX_FRAMES = 4096
MODEL_SHA256 = "24f76d78c5ff3abc62d13102c70281aed84f6ddfad5d83ef3e5e9d8cb6543dc1"
MODEL_PATH = Path("/models/dnp3-lab-candidate.joblib")


class Connection:
    def __init__(self):
        self.flow = Flow()
        self.frames = deque(maxlen=MAX_FRAMES + 1)
        self.bucket = None
        self.first_at = None

    def windows(self, at, fields):
        if at < self.flow.updated:
            return
        self.flow.receive(at, *fields)
        while self.flow.frames:
            decoded = self.flow.frames.popleft()
            stamp = decoded[0]
            if self.first_at is None:
                self.first_at = stamp
            bucket = stamp // WIDTH_US
            if bucket != self.bucket:
                previous, self.bucket = self.bucket, bucket
                frames, self.frames = self.frames, deque(maxlen=MAX_FRAMES + 1)
                # A later decoded frame establishes that the connection spans the end.
                if (previous is not None and self.first_at <= previous * WIDTH_US
                        and 2 <= len(frames) <= MAX_FRAMES and frames[-1][0] > frames[0][0]
                        and len({frame[1] for frame in frames}) == 2):
                    yield previous * WINDOW_SECONDS, list(frames)
            self.frames.append(decoded)


class WindowCapture:
    def __init__(self, directory, started):
        self.directory = directory
        self.started = started
        self.positions = {}
        self.connections = {}

    def poll(self, now):
        idle_limit = 120 * 1_000_000
        for key, connection in list(self.connections.items()):
            if now - connection.flow.updated > idle_limit:
                del self.connections[key]
        paths = sorted(self.directory.glob("dnp3.pcap[0-9]"), key=lambda p: p.stat().st_mtime_ns)
        for path in paths:
            for at, packet in capture_records(path, self.positions, self.started):
                item = segment(packet)
                if not item or now - at > idle_limit:
                    continue
                key, *fields = item
                if key not in self.connections:
                    if len(self.connections) >= 128:
                        continue
                    self.connections[key] = Connection()
                for start, frames in self.connections[key].windows(at, fields):
                    yield key, start, frames


class PassiveMonitor:
    def __init__(self, capture, health, model_path=MODEL_PATH):
        self.capture = capture
        self.health = health
        artifact = model_path.read_bytes()
        if hashlib.sha256(artifact).hexdigest() != MODEL_SHA256:
            raise ValueError("Unrecognized DNP3 Isolation Forest digest")
        with warnings.catch_warnings():
            warnings.simplefilter("error", InconsistentVersionWarning)
            bundle = joblib.load(io.BytesIO(artifact))
        self.pipeline = bundle["isolation"]
        self.columns = list(self.pipeline.feature_names_in_)
        self.cutoff = float(bundle["isolation_cutoff"])
        if (bundle["window_seconds"] != WINDOW_SECONDS or self.columns != bundle["features"]
                or not math.isfinite(self.cutoff)):
            raise ValueError("DNP3 Isolation Forest schema mismatch")
        self.status = dict(mode="passive", model_sha256=MODEL_SHA256, cutoff=self.cutoff,
                           window_seconds=WINDOW_SECONDS, scored=0, flagged=0)

    def poll(self, now_us):
        for (source, port, target), start, frames in self.capture.poll(now_us):
            features = dnp3_features(frames)
            if features.keys() != set(self.columns):
                raise ValueError("Live DNP3 features differ from the model schema")
            batch = pd.DataFrame([features], columns=self.columns)
            score = -float(self.pipeline.score_samples(batch)[0])
            observation = dict(window_start=start, window_end=start + WINDOW_SECONDS,
                               source=source, source_port=port, destination=target,
                               frames=len(frames), score=score, flagged=score > self.cutoff,
                               cutoff=self.cutoff, model_sha256=MODEL_SHA256)
            line = json.dumps(observation, allow_nan=False).encode() + b"\n"
            append_bounded(self.health / "scores.jsonl", line, 8 * 1024**2)
            self.status["scored"] += 1
            self.status["flagged"] += int(observation["flagged"])
            self.status["last_observation"] = observation
        self.status.pop("error", None)

    def heartbeat(self):
        self.status["timestamp"] = time.time()
        temp = self.health / "status.tmp"
        temp.write_text(json.dumps(self.status), encoding="utf-8")
        temp.replace(self.health / "status.json")


def main():
    health = Path("/health")
    capture = WindowCapture(Path("/captures"), time.time_ns() // 1000)
    monitor = PassiveMonitor(capture, health)
    while True:
        try:
            monitor.poll(time.time_ns() // 1000)
        except (OSError, ValueError) as exc:
            monitor.status["error"] = str(exc)
        monitor.heartbeat()
        time.sleep(1)


if __name__ == "__main__":
    main()
