"""Small, explainable telemetry detector; emits JSON Lines for later Wazuh ingestion."""

from __future__ import annotations

import json
import os
import hashlib
import hmac
import io
from collections import OrderedDict
from dataclasses import asdict
from threading import Lock
from time import time
import sklearn
from .integrity import Integrity
from .training_assets import ASSET_BY_ID, asset_id
from .measurement import advances, quality, epoch
from .telemetry_features import FEATURES, TelemetryWindow
from pathlib import Path
from time import monotonic
from time import sleep

import joblib
import paho.mqtt.client as mqtt

from .mqtt_security import configure_tls, telemetry

from .alerting import write_alert
from .alert_store import append_bounded
from .policy import load_policy

HOST = os.getenv("MQTT_HOST", "127.0.0.1")
PORT = int(os.getenv("MQTT_PORT", "1883"))
TOPIC = os.getenv("MQTT_TOPIC", "ot/lab/telemetry")
ALERT_PATH = Path(os.getenv("ALERT_PATH", "output/alerts.jsonl"))
POLICY = load_policy()
WINDOWS = OrderedDict()
LOCK = Lock()
STATUS = Path(os.getenv("DETECTOR_STATUS_PATH", "output/health/detector/status.json"))
JOURNAL = STATUS.with_name("decisions.jsonl")
journal_errors = 0
last_sample = {}
started = monotonic()
expected = os.getenv("EXPECT_FIELD") == "1"
lost = set()
alert_sent_at = {}
MODEL_PATH = Path(os.getenv("MODEL_PATH", "/models/random-forest.joblib"))
# Set only by the isolated, single-run detector-validation process.
VALIDATION_CONTEXT = None


def load_model():
    if not MODEL_PATH.is_file():
        return None
    expected = os.getenv("MODEL_SHA256", "").lower()
    if len(expected) != 64:
        print("Live model disabled: set the approved model's MODEL_SHA256.", flush=True)
        return None
    try:
        with MODEL_PATH.open("rb") as stream:
            artifact = stream.read(64 * 1024 * 1024 + 1)
    except OSError:
        print("Live model disabled: the model file is unreadable.", flush=True)
        return None
    if len(artifact) > 64 * 1024 * 1024 or not hmac.compare_digest(hashlib.sha256(artifact).hexdigest(), expected):
        print("Live model disabled: model size or checksum did not match policy.", flush=True)
        return None
    try:
        bundle = joblib.load(io.BytesIO(artifact))
        if (bundle.get("features") != FEATURES or bundle.get("schema") != 2
                or bundle.get("sklearn") != sklearn.__version__ or bundle.get("policy") != asdict(POLICY)
                or bundle.get("point") != "tank_level_pct"
                or bundle.get("source") not in {"simulated-outstation", "dnp3-outstation"}
                or list(bundle["model"].classes_) != [0, 1] or bundle["model"].n_features_in_ != len(FEATURES)
                or not 0 < bundle["threshold"] <= 1):
            raise ValueError("incompatible model")
        return bundle
    except Exception:
        print("Live model disabled: the approved artifact could not be loaded.", flush=True)
        return None


MODEL_BUNDLE = load_model()


def emit_alert(message: dict[str, object], rule_id: str, severity: str, reason: str, **details) -> None:
    key = (rule_id, str(message.get('source')), str(message.get('run_id')),
           details.get('stage'), asset_id(message), str(message.get('point')))
    now = monotonic()
    if now - alert_sent_at.get(key, float('-inf')) < 2:
        return
    if len(alert_sent_at) >= 1024:
        alert_sent_at.pop(next(iter(alert_sent_at)))
    alert_sent_at[key] = now
    event = message
    context = VALIDATION_CONTEXT
    if context and context["client_id"] == message.get("run_id") and message.get("scenario") == "detector-validation":
        event = {**message, **{k: context[k] for k in (
            "source_ip", "source_port", "destination_ip", "destination_port", "protocol", "transport")},
            "source": context["source_ip"], "destination": context["destination_ip"]}
        details.update(validation_transport="mqtt-fixture-request", validation_topic=context["topic"],
                       validation_client=context["client_id"], fixture_source=message.get("source"))
        reason += " (isolated detector fixture requested over MQTT)"
    alert = write_alert(
        ALERT_PATH,
        sensor="python-ids",
        rule_id=rule_id,
        severity=severity,
        evidence={"reason": reason, "value": message.get("value"), "sequence": message.get("sequence"),
                  "trace_id": message.get("trace_id"), "attack_run_id": message.get("attack_run_id"),
                  "process_sequence": message.get("process_sequence"), "process_session": message.get("process_session"),
                  "sample_time": message.get("sample_time"), **details},
        event=event,
    )
    print(json.dumps({"alert": alert}, separators=(",", ":")), flush=True)


def on_connect(client: mqtt.Client, _userdata: object, _flags: object, reason_code: object, _properties: object) -> None:
    if reason_code == 0:
        client.subscribe(TOPIC, qos=1)
        print(json.dumps({"status": "subscribed", "topic": TOPIC}), flush=True)
    else:
        print(json.dumps({"error": "mqtt_connect_failed", "reason": str(reason_code)}), flush=True)


def journal(path, row):
    global journal_errors
    try:
        append_bounded(path, json.dumps(row, separators=(",", ":")).encode() + b"\n", 16 * 1024**2)
    except OSError:
        journal_errors += 1


def record_comparison(event, status):
    journal(STATUS.with_name("comparisons.jsonl"), {**status, "decided_at": time(),
            "run_id": event.get("run_id"), "asset_id": asset_id(event), "value": event["value"],
            "process_session": event["process_session"], "process_sequence": event["process_sequence"]})


integrity = Integrity(emit_alert, record_comparison)


def on_message(_client, _userdata, packet):
    try:
        message = telemetry(packet.payload, getattr(packet, "topic", None))
    except ValueError as exc:
        print(json.dumps({"error": "invalid_telemetry", "detail": str(exc)}), flush=True)
        return
    with LOCK:
        process(message)


def record_decision(message, state, findings, features=None, score=None):
    row = {key: message.get(key) for key in ("run_id", "trace_id", "source", "point", "sequence",
           "timestamp", "sample_time", "process_session", "process_sequence", "value")}
    row.update(asset_id=asset_id(message), decided_at=time(), quality=state["quality"],
               rules=list(findings), features=features, model_score=score,
               model_threshold=MODEL_BUNDLE["threshold"] if score is not None else None,
               model_sha256=os.getenv("MODEL_SHA256") if score is not None else None)
    journal(JOURNAL, row)


def process(message):
    global expected, started, MODEL_BUNDLE
    source, point = message["source"], message["point"]
    if point not in POLICY.points:
        record_decision(message, quality(message), ["OT-POLICY-001"])
        emit_alert(message, "OT-POLICY-001", "low", "unknown telemetry point")
        return
    now = monotonic()
    asset = asset_id(message)
    if source == "dnp3-outstation" and not expected:
        expected, started = True, now
    state = quality(message)
    if not state["fresh"]:
        record_decision(message, state, ["OT-DELAYED-001"])
        emit_alert(message, "OT-DELAYED-001", "medium", "old or uncertain observation time or identity", **state)
        return
    if source == "dnp3-outstation":
        previous, changed = last_sample.get(asset, (None, now))
        if advances(message, previous):
            last_sample[asset] = message, now
        elif previous and previous["process_session"] == message["process_session"] and (
                message["process_sequence"] < previous["process_sequence"]):
            record_decision(message, state, ["OT-REPLAY-001"])
            emit_alert(message, "OT-REPLAY-001", "medium", "older process observation arrived out of order")
            return
        elif previous and (message["process_session"] != previous["process_session"]
                           or epoch(message["sample_time"]) < epoch(previous["sample_time"])):
            record_decision(message, state, ["OT-DELAYED-001"])
            emit_alert(message, "OT-DELAYED-001", "medium", "superseded field observation")
            return
        elif now - changed > 10:
            emit_alert(message, "OT-STALE-001", "high", "polling continues without process progress")
    integrity.observe(message, now)
    key = source, asset, point, message.get("run_id"), message.get("process_session")
    if key not in WINDOWS and len(WINDOWS) >= 256:
        WINDOWS.popitem(last=False)
    if key not in WINDOWS:
        WINDOWS[key] = TelemetryWindow(POLICY)
    window = WINDOWS[key]
    WINDOWS.move_to_end(key)
    features, hits = window.observe(message)
    for rule, (severity, reason) in hits.items():
        emit_alert(message, rule, severity, reason, features=dict(zip(FEATURES, features)))
    score = None
    bundle = MODEL_BUNDLE
    if bundle and source == bundle["source"] and point == bundle["point"]:
        try:
            score = float(bundle["model"].predict_proba([features])[0, 1])
        except Exception as exc:
            MODEL_BUNDLE = None
            record_decision(message, state, hits, features)
            print(f"Model disabled after inference failure: {type(exc).__name__}", flush=True)
            return
        if score >= bundle["threshold"]:
            emit_alert(message, "OT-ML-001", "medium", "model score reached threshold",
                       score=score, threshold=bundle["threshold"], features=dict(zip(FEATURES, features)),
                       model_sha256=os.getenv("MODEL_SHA256"))
    record_decision(message, state, hits, features, score)


def watchdog(connected):
    now = monotonic()
    integrity.sweep(now)
    assets = {}
    for asset, definition in ASSET_BY_ID.items():
        previous, changed = last_sample.get(asset, (None, started))
        event = previous or {"source": "dnp3-outstation", "protocol": "DNP3-to-MQTT",
                             "asset_id": asset, "point": definition["point"]}
        silent = now - changed > 15 or bool(previous and not quality(previous)["fresh"])
        if expected and silent and asset not in lost:
            emit_alert(event, "OT-LINK-LOSS-001", "high", "no current observation for this asset")
            lost.add(asset)
        elif previous and not silent and asset in lost:
            emit_alert(event, "OT-LINK-RECOVERED-001", "low", "current observations resumed")
            lost.remove(asset)
        assets[asset] = {"state": "offline" if asset in lost else
                         "waiting" if not previous else quality(previous, progress_age=now-changed)["quality"],
                         "progress_age": round(now - changed, 1) if previous else None,
                         "comparison": integrity.latest.get(asset)}
    return {"timestamp": time(), "connected": connected, "expected": expected,
            "model_source": MODEL_BUNDLE["source"] if MODEL_BUNDLE else None,
            "journal_errors": journal_errors, "evicted": integrity.evicted, "assets": assets}


def main() -> None:
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="ics-ids-detector")
    configure_tls(client)
    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(HOST, PORT, keepalive=30)
    client.loop_start()
    try:
        while True:
            with LOCK:
                data = json.dumps(watchdog(client.is_connected()))
            try:
                STATUS.parent.mkdir(parents=True, exist_ok=True)
                temporary = STATUS.with_suffix(".tmp")
                temporary.write_text(data, encoding="utf-8")
                temporary.replace(STATUS)
            except OSError as exc:
                print(f"Detector heartbeat unavailable: {exc.strerror}", flush=True)
            sleep(1)
    finally:
        client.loop_stop()
        client.disconnect()


if __name__ == "__main__":
    main()
