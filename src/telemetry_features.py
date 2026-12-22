"""Identical event-time features for online and offline telemetry decisions."""
from collections import deque

from .measurement import epoch

FEATURES = ["value", "value_delta", "sequence_delta", "elapsed_seconds", "window_count"]


class TelemetryWindow:
    def __init__(self, policy):
        self.policy = policy
        self.times = deque(maxlen=policy.rate_limit_messages + 1)
        self.high = self.value = self.stamp = None

    def observe(self, event):
        point = self.policy.points[event["point"]]
        value = float(event["value"])
        seq = event["sequence"]
        stamp = epoch(event.get("timestamp"))
        if stamp is None:
            raise ValueError("timestamp with UTC offset required")
        delta = 0 if self.value is None else value - self.value
        step = 1 if self.high is None else seq - self.high
        elapsed = 0 if self.stamp is None else stamp - self.stamp
        current = stamp if self.stamp is None else max(stamp, self.stamp)
        self.times.append(current)
        while current - self.times[0] > self.policy.rate_window_seconds:
            self.times.popleft()
        findings = {}
        if len(self.times) > self.policy.rate_limit_messages:
            findings["OT-FLOOD-001"] = ("medium", "source message rate exceeds policy")
        if step <= 0:
            findings["OT-REPLAY-001"] = ("medium", "duplicate or non-increasing sequence")
        if not point.minimum <= value <= point.maximum:
            findings["OT-RANGE-001"] = ("high", "value outside point limits")
        if abs(delta) > point.max_delta:
            findings["OT-RATE-001"] = ("high", "change exceeded point delta")
        if step > 0 and elapsed >= 0:
            self.high, self.value = seq, value
        self.stamp = current
        return [value, delta, step, elapsed, len(self.times)], findings
