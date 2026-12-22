"""Independent, read-only inference on live DNP3 flows and MQTT publications."""
import hashlib
import io
import json
import queue
import time
import warnings
from collections import Counter, defaultdict, deque
from pathlib import Path

import joblib
import pandas as pd
import paho.mqtt.client as mqtt
from sklearn.exceptions import InconsistentVersionWarning

from .alerting import write_alert
from .dnp3_capture import Capture
from .mqtt_security import configure_tls, telemetry
from .packet_features import dnp3_features, mqtt_publish
from .policy import load_policy
from .training_assets import asset_id

DIGESTS = {
    "dnp3": "6a292c7b5fbc03bb741f593df5a6087541e87bb42ca59c83e6aca92c2691e81b",
    "mqtt": "455d51301a7efe79f4162b69f2586c0fb5d7d00c8bef7c8c38fae3ed0f308d06",
}
STATUS = Path("/health/status.json")
ALERTS = Path("/var/log/ics-ids/alerts.jsonl")
POLICY = load_policy()
CONTROL_CODES = {"COLD_RESTART": 13, "WARM_RESTART": 14, "STOP_APP": 18,
                 "INIT_DATA": 15, "DISABLE_UNSOLICITED": 21}


def supported(protocol, label, evidence):
    if protocol == "mqtt":
        return label in ("dos", "flood") and evidence.get("window_count", 0) > POLICY.rate_limit_messages
    if label in CONTROL_CODES:
        return CONTROL_CODES[label] in evidence["requests"]
    return label in ("REPLAY", "DNP3_INFO", "DNP3_ENUMERATE")


class Scorer:
    def __init__(self, protocol):
        self.protocol = protocol
        self.counts = Counter()
        self.last_alert = {}
        self.status = {"scored": 0, "alerts": 0, "counts": self.counts}
        path = Path("/models") / (protocol + "-random-forest.joblib")
        with path.open("rb") as stream:
            artifact = stream.read(100 * 1024**2)
        if hashlib.sha256(artifact).hexdigest() != DIGESTS[protocol]:
            raise ValueError("Unrecognized model digest")
        with warnings.catch_warnings():
            warnings.simplefilter("error", InconsistentVersionWarning)
            bundle = joblib.load(io.BytesIO(artifact))
        self.pipeline = bundle["pipeline"]
        self.pipeline.named_steps["classifier"].n_jobs = 1
        self.columns = list(self.pipeline.feature_names_in_)
        if self.columns != bundle["features"]:
            raise ValueError("Training schema mismatch")
        self.status.update(sha256=DIGESTS[protocol], features=len(self.columns))

    def score(self, samples):
        if not samples:
            return
        keys = [column.strip() for column in self.columns]
        if any(row.keys() != set(keys) for row, _ in samples):
            raise ValueError("Live features differ from model schema")
        frame = pd.DataFrame([row for row, _ in samples], columns=keys)
        frame.columns = self.columns
        probabilities = self.pipeline.predict_proba(frame)
        for scores, (_, evidence) in zip(probabilities, samples):
            index = scores.argmax()
            self.record(str(self.pipeline.classes_[index]), float(scores[index]), evidence)

    def record(self, label, confidence, evidence):
        normal = label in ("legitimate", "NORMAL")
        # High votes alone produced false DoS alarms on ordinary TLS publishes.
        candidate = not normal and confidence >= 0.90 and supported(self.protocol, label, evidence)
        now = time.time()
        self.counts[label] += 1
        self.status["scored"] += 1
        self.status.update(last_at=now, label=label, confidence=round(confidence, 6),
                           decision="normal" if normal else "candidate" if candidate else "abstain",
                           observation=evidence)
        key = (label, evidence["source"], evidence.get("topic"), evidence.get("asset_id"))
        if not candidate or now - self.last_alert.get(key, 0) < 60:
            return
        self.last_alert[key] = now
        protocol = self.protocol.upper()
        write_alert(ALERTS, sensor=self.protocol + "-ml", rule_id=f"OT-{protocol}-ML-001",
                    severity="medium", event=dict(protocol=protocol, scenario="live-packet-ml",
                                                  run_id=evidence.get("run_id"), asset_id=evidence.get("asset_id"),
                                                  source=evidence["source"], destination=evidence["destination"],
                                                  source_port=evidence.get("source_port"),
                                                  destination_port=evidence.get("destination_port"),
                                                  transport=evidence.get("transport")),
                    evidence=dict(evidence, predicted_label=label, confidence=round(confidence, 6),
                                  model_sha256=DIGESTS[self.protocol],
                                  reason=f"Experimental {protocol} model flagged {label} ({confidence:.1%})"))
        self.status["alerts"] += 1


def subscribe(pending, status, client_id="ics-ids-packet-ml"):
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
    configure_tls(client)
    previous = None
    arrivals = defaultdict(lambda: deque(maxlen=POLICY.rate_limit_messages + 1))

    def connected(client, userdata, flags, reason, properties):
        nonlocal previous
        previous = None
        arrivals.clear()
        if reason == 0:
            client.subscribe("ot/lab/telemetry/+", qos=1)

    def receive(client, userdata, message):
        nonlocal previous
        now = time.monotonic()
        delta = now - previous if previous is not None else None
        previous = now
        evidence = dict(source="mosquitto", destination="ics-ids-packet-ml",
                        topic=message.topic, mid=message.mid, qos=message.qos,
                        measurement="decrypted PUBLISH length and interarrival")
        try:
            event = telemetry(message.payload, message.topic)
        except ValueError:
            event = None
        if event:
            asset = asset_id(event)
            window = arrivals[message.topic, asset]
            window.append(now)
            while now - window[0] > POLICY.rate_window_seconds:
                window.popleft()
            evidence.update(asset_id=asset, run_id=event.get("run_id"), window_count=len(window),
                            sequence=event["sequence"],
                            window_seconds=POLICY.rate_window_seconds)
        if delta is None:
            return
        try:
            pending.put_nowait((mqtt_publish(message, delta), evidence))
        except queue.Full:
            status["mqtt_dropped"] += 1

    client.on_connect = connected
    client.on_message = receive
    client.connect_async("mosquitto", 8883)
    client.loop_start()
    return client


def main():
    status = {"mqtt_dropped": 0}
    models = {}
    for name in DIGESTS:
        try:
            models[name] = Scorer(name)
            status[name] = models[name].status
        except Exception as exc:
            status[name] = {"error": str(exc)}
            print(f"{name} model unavailable: {exc}", flush=True)
    pending = queue.Queue(maxsize=2048)
    client = subscribe(pending, status) if "mqtt" in models else None
    capture = Capture()
    while True:
        if client:
            status["mqtt_connected"] = client.is_connected()
            batch = []
            for _ in range(min(256, pending.qsize())):
                batch.append(pending.get_nowait())
            models["mqtt"].score(batch)
        if "dnp3" in models:
            try:
                for (source, port, target), frames in capture.poll():
                    features = dnp3_features(frames)
                    evidence = dict(source=source, destination=target, source_port=port,
                                    destination_port=20000, transport="TCP",
                                    frames=len(frames), duration_us=features["duration"],
                                    requests=sorted({row[3] for row in frames if row[1]}),
                                    request=features["mostCommonREQ_FUNC_CODE"],
                                    response=features["mostCommonRESP_FUNC_CODE"])
                    models["dnp3"].score([(features, evidence)])
                status.pop("capture_error", None)
            except (OSError, ValueError) as exc:
                status["capture_error"] = str(exc)
        status["timestamp"] = time.time()
        temp = STATUS.with_suffix(".tmp")
        temp.write_text(json.dumps(status), encoding="utf-8")
        temp.replace(STATUS)
        time.sleep(1)


if __name__ == "__main__":
    main()
