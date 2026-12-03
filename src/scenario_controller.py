"""Run one fixed, bounded scenario at a time inside the isolated lab."""
import os
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
from uuid import uuid4
from .training_assets import ASSET_BY_ID, PRIMARY_ASSET

MQTT_SCENARIOS = frozenset(('fdi', 'replay', 'flood', 'topic'))
DNP3_SCENARIOS = frozenset(('dnp3-cold', 'dnp3-warm', 'dnp3-write', 'dnp3-select', 'dnp3-operate', 'dnp3-flood'))


class ScenarioController:
    def __init__(self, folder=None):
        self.lock = threading.Lock()
        self.process = None
        self.state = {'status': 'idle'}
        self.folder = Path(folder) if folder else None
        if self.folder:
            try:
                self.state = json.loads((self.folder / 'last-launch.json').read_text(encoding='utf-8'))
                if self.state.get('status') == 'running':
                    self.state['status'] = 'interrupted'
            except (OSError, ValueError):
                pass

    def save(self):
        if self.folder:
            self.folder.mkdir(parents=True, exist_ok=True)
            temp = self.folder / 'last-launch.tmp'
            temp.write_text(json.dumps(self.state), encoding='utf-8')
            temp.replace(self.folder / 'last-launch.json')

    def snapshot(self):
        with self.lock:
            return dict(self.state)

    def start(self, scenario, asset=PRIMARY_ASSET):
        if not isinstance(scenario, str) or scenario not in MQTT_SCENARIOS | DNP3_SCENARIOS:
            raise ValueError('Unknown scenario')
        if asset not in ASSET_BY_ID:
            raise ValueError('Unknown training PLC')
        with self.lock:
            if self.process is not None:
                raise RuntimeError('A scenario is already running')
            module = 'ics_ids.live_attack' if scenario in MQTT_SCENARIOS else 'ics_ids.lab_scenarios'
            launch_id = 'demo-' + scenario + '-' + uuid4().hex[:12]
            proc = subprocess.Popen([sys.executable, '-m', module, '--scenario', scenario],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env={'PATH': os.environ.get('PATH', ''), 'PYTHONUNBUFFERED': '1',
                     'LAB_RUN_ID': launch_id, 'LAB_ASSET_ID': asset})
            self.process = proc
            self.state = {'status': 'running', 'scenario': scenario, 'launch_id': launch_id,
                          'asset_id': asset if scenario in MQTT_SCENARIOS else 'shared DNP3 endpoint',
                          'started_at': time.time()}
            self.save()
            threading.Thread(target=self._wait, args=(proc,), daemon=True).start()
            return dict(self.state)

    def _wait(self, proc):
        try:
            code = proc.wait(timeout=75)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            code = None
        with self.lock:
            if self.process is proc:
                self.state.update(status=('cancelled' if self.state.get('cancelling') else
                                          'timed out' if code is None else
                                          'completed' if code == 0 else 'failed'),
                                  ended_at=time.time())
                self.state.pop('cancelling', None)
                self.process = None
                self.save()

    def cancel(self):
        with self.lock:
            if self.process is None:
                raise RuntimeError('No scenario is running')
            self.state['cancelling'] = True
            try:
                self.process.terminate()
            except ProcessLookupError:
                pass
            return dict(self.state)
