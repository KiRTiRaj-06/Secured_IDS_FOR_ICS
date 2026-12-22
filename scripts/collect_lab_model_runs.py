"""Run labeled operator, reconnect and sensor fault checks in the simulator."""
import json
import subprocess
import time
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "--profile", "*"]
HMI = """
import http.client, json, os, time
connection = http.client.HTTPConnection("127.0.0.1", int(os.getenv("HMI_PORT", "8080")), timeout=5)
cookie = ""
def request(path, data=None, expected=200):
    global cookie
    headers = {"Origin": f"https://127.0.0.1:{connection.port}",
               "Content-Type": "application/json", "Cookie": cookie}
    connection.request("GET" if data is None else "POST", path,
                       None if data is None else json.dumps(data), headers)
    response = connection.getresponse()
    body = json.loads(response.read())
    if response.status != expected:
        raise RuntimeError(f"{path} returned {response.status}")
    if response.getheader("Set-Cookie"):
        cookie = response.getheader("Set-Cookie").split(";", 1)[0]
    return body
request("/api/login", {"role": "operator", "password": os.environ["DASHBOARD_ADMIN_PASSWORD"]})
def set_state(command, key, target):
    request("/api/command", {"command": command, "value": target}, 202)
    for _ in range(12):
        if request("/api/state")["process_state"][key] == target:
            return time.time()
        time.sleep(.4)
    raise RuntimeError(f"State did not follow {command}")
original = request("/api/state")
if not original.get("connected"):
    raise RuntimeError("Simulator telemetry is stale")
events = []
for command, key in (("set_pump", "pump_enabled"), ("set_inlet", "inlet_open")):
    value = original["process_state"][key]
    event = {"command": command}
    events.append(event)
    try:
        event["changed_at"] = set_state(command, key, not value)
        time.sleep(4)
    finally:
        event["restored_at"] = set_state(command, key, value)
request("/api/logout", {})
print(json.dumps(events))
"""


def compose(*args, **kwargs):
    return subprocess.run([*COMPOSE, *args], cwd=ROOT, check=True, text=True, **kwargs)


def main():
    run = uuid4().hex[:8]
    folder = ROOT / "output" / "ml-research" / f"readiness-{run}"
    folder.mkdir(parents=True)
    compose("build", "packet-ml")
    manifest = {}

    def collect(name, action, seconds=40, fault=None):
        filename = f"{name}.jsonl"
        command = [*COMPOSE, "run", "--rm", "--no-deps", "-v", f"{folder}:/research",
                   "packet-ml", "python", "-m", "ics_ids.collect_packet_baseline",
                   "--output", f"/research/{filename}", "--session", f"{name}-{run}", "--seconds", str(seconds)]
        if fault:
            command.extend(["--anomaly-run", fault])
        with subprocess.Popen(command, cwd=ROOT) as process:
            try:
                deadline = time.monotonic() + 25
                while not (folder / filename).exists() or (folder / filename).stat().st_size == 0:
                    if time.monotonic() >= deadline or process.poll() is not None:
                        raise RuntimeError(f"{name}: collector did not see traffic")
                    time.sleep(.5)
                manifest[name] = action()
            finally:
                if process.wait(timeout=seconds + 30):
                    raise RuntimeError(f"{name}: collection failed")
        (folder / "manifest.json").write_text(json.dumps(manifest, indent=2))

    collect("operator", lambda: json.loads(compose("exec", "-T", "hmi", "python", "-",
                                                   input=HMI, capture_output=True).stdout))

    def reconnect():
        started = time.time()
        compose("restart", "dnp3-live-gateway", "site-historian")
        return {"restart_started_at": started, "restart_returned_at": time.time()}

    collect("reconnect", reconnect)

    def fault():
        # Test telemetry has its own publisher topic and cannot actuate the plant.
        compose("run", "--rm", "--no-deps", "-e", "SCENARIO=fdi", "-e", "MAX_MESSAGES=20",
                "-e", f"EVENT_PATH=/manifests/readiness-{run}.jsonl", "-e", f"RUN_ID=readiness-{run}",
                "simulator", stdout=subprocess.DEVNULL)
        return {"run_id": f"readiness-{run}", "positive_sequence_from": 5}

    collect("sensor-fault", fault, seconds=48, fault=f"readiness-{run}")

    def outage():
        try:
            compose("stop", "dnp3-live-gateway")
            began = time.time()
            time.sleep(18)
        finally:
            ended = time.time()
            compose("start", "dnp3-live-gateway")
        return {"no_poll_start": began, "no_poll_end": ended}

    collect("dnp3-outage", outage)
    print(folder)


if __name__ == "__main__":
    main()
