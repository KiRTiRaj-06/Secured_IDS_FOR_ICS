"""Store consistent lab DNP3 observations for the historian publisher."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from time import sleep
from uuid import uuid4

from .site_historian import connect, record
from dnp3_python.dnp3station.master_new import MyMasterNew
from .flow_evidence import receipt
from .training_assets import ASSETS, SAMPLE_TIME_INDEX, SESSION_INDEX


DNP3_HOST = os.getenv("DNP3_HOST", "dnp3-outstation")
DNP3_SOURCE = os.getenv("DNP3_SOURCE", "dnp3-outstation")
DNP3_PORT = int(os.getenv("DNP3_PORT", "20000"))
MASTER_ADDRESS = int(os.getenv("DNP3_MASTER_ADDRESS", "2"))
OUTSTATION_ADDRESS = int(os.getenv("DNP3_OUTSTATION_ADDRESS", "1"))
POLL_INTERVAL = max(1.0, float(os.getenv("DNP3_POLL_INTERVAL", "3.0")))


def main() -> None:
    dnp3 = MyMasterNew(
        master_ip="0.0.0.0",
        outstation_ip=DNP3_HOST,
        port=DNP3_PORT,
        master_id=MASTER_ADDRESS,
        outstation_id=OUTSTATION_ADDRESS,
    )
    dnp3.start()
    db = connect()
    sequences = {asset['asset_id']: 0 for asset in ASSETS}
    run_id = "dnp3-live-" + uuid4().hex
    try:
        while True:
            for asset in ASSETS:
                before = dnp3.get_val_by_group_variation_index(30, 6, SAMPLE_TIME_INDEX)
                session = dnp3.get_val_by_group_variation_index(30, 6, SESSION_INDEX)
                value = dnp3.get_val_by_group_variation_index(30, 6, asset['value_index'])
                process_sequence = dnp3.get_val_by_group_variation_index(30, 6, asset['sequence_index'])
                after = dnp3.get_val_by_group_variation_index(30, 6, SAMPLE_TIME_INDEX)
                if (not before or before != after or not 0 < before < 253402300799000
                        or not session or not 0 < session < 2**48 or int(session) != session):
                    print("Waiting for a consistent DNP3 snapshot", flush=True)
                    continue
                if (value is not None and -1e9 <= value <= 1e9 and process_sequence is not None
                        and 0 < process_sequence < 2**53 and int(process_sequence) == process_sequence):
                    sequences[asset['asset_id']] += 1
                    sequence = sequences[asset['asset_id']]
                    event = {
                        "schema_version": 2,
                        "process_session": int(session),
                        "sample_time": datetime.fromtimestamp(before / 1000, timezone.utc).isoformat(),
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "run_id": run_id,
                        "sensor": "dnp3-gateway",
                        "source": DNP3_SOURCE,
                        "destination": "mosquitto",
                        "protocol": "DNP3-to-MQTT",
                        "scenario": "dnp3-live-lab",
                        "point": asset["point"],
                        "asset_id": asset["asset_id"],
                        "asset_name": asset["name"],
                        "unit": asset["unit"],
                        "value": float(value),
                        "sequence": sequence,
                        "process_sequence": int(process_sequence) if process_sequence is not None else None,
                        "trace_id": f"{run_id}:{asset['asset_id']}:{sequence}",
                        "trace_stage": "L3-dnp3-to-mqtt",
                    }
                    record(db, event)
                    try:
                        receipt("L3-historian-commit", event)
                    except OSError as exc:
                        print(f"Historian receipt unavailable: {exc.strerror}", flush=True)
                    print(json.dumps({"stored": event}), flush=True)
                else:
                    print("DNP3 poll returned no analog value yet", flush=True)
            sleep(POLL_INTERVAL)
    finally:
        db.close()
        dnp3.shutdown()


if __name__ == "__main__":
    main()
