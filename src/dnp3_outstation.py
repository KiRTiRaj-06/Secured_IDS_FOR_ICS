"""Software DNP3 outstation that exposes one changing analog tank-level point.

This is an isolated laboratory device. It does not control physical equipment.
"""

from __future__ import annotations

import os
import json
from pathlib import Path
from time import sleep

from dnp3_python.dnp3station.outstation_new import MyOutStationNew
from pydnp3 import opendnp3
from .training_assets import ASSETS


HOST = os.getenv("DNP3_BIND_HOST", "0.0.0.0")
PORT = int(os.getenv("DNP3_PORT", "20000"))
MASTER_ADDRESS = int(os.getenv("DNP3_MASTER_ADDRESS", "2"))
OUTSTATION_ADDRESS = int(os.getenv("DNP3_OUTSTATION_ADDRESS", "1"))
INTERVAL = max(0.5, float(os.getenv("DNP3_POINT_INTERVAL", "2.0")))


def main() -> None:
    outstation = MyOutStationNew(
        outstation_ip=HOST,
        port=PORT,
        master_id=MASTER_ADDRESS,
        outstation_id=OUTSTATION_ADDRESS,
    )
    outstation.start()
    state_path = Path(os.getenv("PLANT_STATE_PATH", "/plant/state.json"))
    try:
        while True:
            try:
                plant = json.loads(state_path.read_text(encoding="utf-8"))
                for asset in ASSETS:
                    event = plant.get('assets', {}).get(asset['asset_id'])
                    if event is None and asset['asset_id'] == 'PLC-T01':
                        event = plant
                    if event is None:
                        continue
                    level, sequence = float(event['value']), int(event['sequence'])
                    outstation.apply_update(opendnp3.Analog(value=level), index=asset['value_index'])
                    outstation.apply_update(opendnp3.Analog(value=sequence), index=asset['sequence_index'])
                    print(json.dumps({'stage': 'L1-outstation', 'asset_id': asset['asset_id'],
                                      'value': level, 'process_sequence': sequence}), flush=True)
            except (OSError, ValueError, KeyError) as exc:
                print(f"Waiting for valid shared plant state: {exc}", flush=True)
            sleep(INTERVAL)
    finally:
        outstation.shutdown()


if __name__ == "__main__":
    main()
