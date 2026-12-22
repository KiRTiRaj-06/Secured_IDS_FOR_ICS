"""Collect read-only DNP3 timing trials alongside the running Compose OT lab."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parents[1] / "output/ml-research/dnp3-15s"
CASES = {"normal": (3, 2), "slow-poll": (8, 2), "fast-poll": (1, 2),
         "slow-update": (3, 6), "fast-update": (3, 1)}


def configuration(folder):
    doc = {"volumes": {"plant": {"external": True, "name": "ics-secure-ids_plant-state"}},
           "networks": {}, "services": {}}
    services = doc["services"]
    for case, (poll, update) in CASES.items():
        (folder / case).mkdir()
        doc["networks"][case] = {"internal": True}
        station, tap, cap, gateway = [prefix + case for prefix in ("out-", "tap-", "cap-", "gw-")]
        base = dict(cap_drop=["ALL"], security_opt=["no-new-privileges:true"], init=True,
                    networks=[case], pids_limit=128, pull_policy="never")
        services[station] = dict(base, image="ics-secure-ids-dnp3-outstation",
            command=["python", "-m", "ics_ids.dnp3_outstation"], volumes=["plant:/plant:ro"],
            environment={"DNP3_POINT_INTERVAL": str(update), "PLANT_STATE_PATH": "/plant/state.json"})
        services[tap] = dict(base, image="ics-secure-ids-dnp3-tap", depends_on=[station],
            command=["python", "-m", "ics_ids.tcp_relay"],
            environment={"RELAY_UPSTREAM_HOST": station, "AUTHORIZED_DNP3_CLIENT_HOST": gateway})
        services[cap] = dict(image="ics-secure-ids-capture-dnp3", network_mode="service:" + tap,
            pull_policy="never", volumes=[f"./{case}:/captures"], cap_add=["NET_RAW", "NET_ADMIN"],
            command="-i any -n -s 0 -U -C 5 -W 4 -w /captures/dnp3.pcap tcp port 20000".split())
        services[gateway] = dict(base, image="ics-secure-ids-dnp3-live-gateway", depends_on=[cap],
            command=["python", "-m", "ics_ids.dnp3_live_gateway"],
            tmpfs=["/historian:uid=10001,gid=10001", "/var/log/ics-ids/flow:uid=10001,gid=10001"],
            environment={"DNP3_HOST": tap, "DNP3_POLL_INTERVAL": str(poll)})
    return doc


def collect(folder, count, digest):
    project = "dnp3-trial-" + uuid.uuid4().hex[:12]
    folder.mkdir()
    config = folder / "compose.json"
    config.write_text(json.dumps(configuration(folder), indent=2))
    compose = ["docker", "compose", "--progress", "quiet", "-p", project, "-f", str(config)]

    def snapshot():
        cmd = "import json,time; p=json.load(open('/plant/state.json')); print(json.dumps([time.time(),p['timestamp'],p['process_session']]))"
        return json.loads(subprocess.check_output(compose + ["exec", "-T", "out-normal", "python", "-c", cmd]))

    try:
        subprocess.run(compose + ["up", "-d", "--no-build"], check=True)
        first = snapshot()
        start = (int(first[0] + 10) // 15 + 1) * 15
        end = start + count * 15
        manifest = {"project": project, "model_sha256": digest, "start": start, "end": end,
                    "plant_start": first, "cases": {case: {"poll_s": p, "update_s": u,
                    "label": "normal" if case == "normal" else "anomaly"} for case, (p, u) in CASES.items()}}
        (folder / "trial.json").write_text(json.dumps(manifest, indent=2))
        print(folder, start, end, flush=True)
        time.sleep(end + 12 - first[0])
        last = snapshot()
        running = subprocess.check_output(compose + ["ps", "--status", "running", "--services"], text=True)
        if len(running.splitlines()) != 4 * len(CASES) or first[1] == last[1] or last[0] < end:
            raise RuntimeError("Incomplete trial or stale plant")
        manifest["plant_end"] = last
        (folder / "trial.json").write_text(json.dumps(manifest, indent=2))
    finally:
        subprocess.run(compose + ["down", "--timeout", "3"], check=True)
    print({case: sum(p.stat().st_size for p in (folder / case).glob("dnp3.pcap?")) for case in CASES}, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", type=int, default=5)
    parser.add_argument("--runs", type=int, default=2)
    args = parser.parse_args()
    if not (1 <= args.windows <= 60 and 1 <= args.runs <= 10):
        parser.error("Use 1-60 windows and 1-10 runs")
    digest = hashlib.sha256((ROOT / "model/dnp3-lab-candidate.joblib").read_bytes()).hexdigest()
    study = ROOT / ("live-" + uuid.uuid4().hex[:10])
    study.mkdir()
    for number in range(args.runs):
        collect(study / f"run-{number + 1}", args.windows, digest)
