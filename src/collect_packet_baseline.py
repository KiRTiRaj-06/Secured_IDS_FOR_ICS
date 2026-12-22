"""Collect feature-only observations during a labeled lab session."""
import argparse
import json
import queue
import time
from pathlib import Path

from .dnp3_capture import Capture
from .live_packet_ml import subscribe
from .packet_features import dnp3_features


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--session", required=True)
    parser.add_argument("--seconds", type=int, default=180)
    parser.add_argument("--anomaly-run", help="Run ID of the isolated sensor-value fault simulator")
    args = parser.parse_args()
    pending = queue.Queue(maxsize=2048)
    status = {"mqtt_dropped": 0}
    client = subscribe(pending, status, client_id=f"ics-ids-collector-{args.session}")
    capture = Capture()
    deadline = time.monotonic() + args.seconds
    try:
        with args.output.open("x", encoding="utf8") as stream:
            def record(protocol, features, label="normal"):
                stream.write(json.dumps({"protocol": protocol, "label": label,
                                         "session": args.session, "observed_at": time.time(),
                                         "features": features}) + "\n")

            while time.monotonic() < deadline:
                while not pending.empty():
                    row, evidence = pending.get_nowait()
                    if evidence["topic"] in ("ot/lab/telemetry/process", "ot/lab/telemetry/historian"):
                        record("mqtt", row)
                    elif args.anomaly_run and evidence.get("run_id") == args.anomaly_run:
                        record("mqtt", row, "anomaly" if evidence.get("sequence", 0) >= 5 else "normal")
                for _, frames in capture.poll():
                    if all(function in (0, 1) for _, master, _, function, _ in frames if master):
                        record("dnp3", dnp3_features(frames))
                stream.flush()
                time.sleep(0.5)
    finally:
        client.disconnect()
        client.loop_stop()
    print(json.dumps(status))


if __name__ == "__main__":
    main()
