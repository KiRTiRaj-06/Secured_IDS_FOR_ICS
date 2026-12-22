"""Apply the configured service identity and validate bounded telemetry."""

import json
import math
import os
import ssl
from pathlib import Path

from .training_assets import ASSET_BY_ID, asset_id


PUBLISHERS = {
    "ot/lab/telemetry/process": "process-simulator",
    "ot/lab/telemetry/historian": "dnp3-outstation",
    "ot/lab/telemetry/simulated": "simulated-outstation",
    "ot/lab/telemetry/gateway": "dnp3-gateway",
}


def configure_tls(client):
    directory = os.getenv("MQTT_TLS_DIR")
    if directory:
        identity = Path(directory)
        context = ssl.create_default_context(cafile=identity / "ca.pem")
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(identity / "cert.pem", identity / "key.pem")
        client.tls_set_context(context)


def telemetry(payload, topic=None):
    if len(payload) > 12_288:
        raise ValueError("telemetry too large")
    try:
        event = json.loads(payload)
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid telemetry JSON") from exc
    if not isinstance(event, dict) or asset_id(event) not in ASSET_BY_ID:
        raise ValueError("unknown telemetry asset")
    if os.getenv("MQTT_TLS_DIR") and (topic not in PUBLISHERS or PUBLISHERS[topic] != event.get("source")):
        raise ValueError("telemetry source does not match the publisher topic")
    for key in ("source", "point", "run_id", "trace_id", "attack_run_id", "timestamp", "sample_time", "scenario"):
        field = event.get(key)
        if field is not None and (not isinstance(field, str) or len(field) > 200):
            raise ValueError(f"invalid telemetry {key}")
    for key in ("sequence", "process_sequence", "process_session"):
        field = event.get(key)
        if field is not None and (type(field) is not int or not 0 <= field < 2**53):
            raise ValueError(f"invalid telemetry {key}")
    if not event.get("source") or not event.get("point") or type(event.get("sequence")) is not int:
        raise ValueError("missing source, point or sequence")
    if event["source"] in {"process-simulator", "dnp3-outstation"} and event["point"] != ASSET_BY_ID[asset_id(event)]["point"]:
        raise ValueError("unexpected asset and point combination")
    value = event.get("value")
    if type(value) not in (int, float) or not -1e9 <= value <= 1e9 or not math.isfinite(value):
        raise ValueError("invalid telemetry value")
    return event
