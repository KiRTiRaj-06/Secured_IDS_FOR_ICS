"""Check the local BridgeWatch HTTPS path using the lab CA. Never print credentials."""
import argparse
import http.cookiejar
import json
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


class Session:
    def __init__(self, port):
        self.base = f"https://localhost:{int(port)}"
        context = ssl.create_default_context(cafile=ROOT / ".secrets/bridgewatch-demo-ca.crt")
        self.client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def request(self, path, body=None, expected=200, raw=False):
        request = urllib.request.Request(self.base + path, headers={"Origin": self.base, "Content-Type": "application/json"},
                                         data=None if body is None else json.dumps(body).encode())
        try:
            response = self.client.open(request, timeout=22)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            require(response.status == expected, f"{self.base}{path} returned {response.status}, expected {expected}")
            if path == "/api/login":
                cookie = response.headers.get("Set-Cookie", "")
                require(all(x in cookie for x in ("HttpOnly", "Secure", "SameSite=Strict")), "Cookie flags missing")
            if raw:
                return response.read()
            return json.load(response) if expected < 300 else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", action="store_true")
    parser.add_argument("--packet-ml", action="store_true", help="Verify fresh predictions from both packet models")
    parser.add_argument("--audit-command", action="store_true", help="Reapply the existing simulator inlet setting")
    args = parser.parse_args()
    config = json.loads(subprocess.check_output(["docker", "compose", "--profile", "live", "config", "--format", "json"],
                                               cwd=ROOT))
    services = config["services"]
    env = services["it-ot-gateway"]["environment"]
    ports = {int(p["target"]): int(p["published"]) for p in services["local-web"]["ports"]}
    hmi, ids, enterprise = Session(ports[8090]), Session(ports[8092]), Session(8443)
    report = {"utc": datetime.now(timezone.utc).isoformat(), "traces": {}}
    if args.packet_ml:
        viewer = services["ids-dashboard"]["environment"]["DASHBOARD_VIEWER_PASSWORD"]
        ids.request("/api/login", {"role": "viewer", "password": viewer})
        overview = ids.request("/api/overview")
        initial = overview.get("packet_ml", {})
        for _ in range(20):
            time.sleep(1)
            models = ids.request("/api/overview").get("packet_ml", {})
            if all(models.get(name, {}).get("fresh") and
                   models[name]["scored"] > initial.get(name, {}).get("scored", 0)
                   for name in ("dnp3", "mqtt")):
                break
        else:
            raise RuntimeError("Both packet model counters must advance on live traffic")
        require(models["mqtt_connected"] and not models.get("capture_error"), "ML input unavailable")
        require(models["dnp3"]["features"] == 88 and models["mqtt"]["features"] == 15,
                "Unexpected packet model schema")
        ids.request("/api/logout", {})
        print(json.dumps(models, indent=2))
        return
    viewer = env["DASHBOARD_VIEWER_PASSWORD"]
    admin = env["DASHBOARD_ADMIN_PASSWORD"]
    sessions = [(hmi, "/api/overview"), (ids, "/api/overview"), (enterprise, "/api/telemetry")]
    for client, route in sessions:
        client.request(route, expected=401)
        page = client.request("/", raw=True)
        require(b'nonce="' in page and b"__LIVE_PACKET_MAP_SCRIPT__" not in page, "Incomplete HTTPS page")
        identity = {"username": env["DASHBOARD_VIEWER_USER"]} if client is enterprise else {"role": "viewer"}
        login = client.request("/api/login", {**identity, "password": viewer})
        require(login["role"] == "viewer", "Wrong session role")
    hmi.request("/api/command", {}, 403)
    ids.request("/api/capture", {"point": "mqtt"}, 403)
    enterprise.request("/favicon.ico", expected=204, raw=True)
    data = enterprise.request("/api/telemetry")
    require(data["read_only"], "Enterprise write access unexpected")
    hmi_data = hmi.request("/api/overview")
    require(all(hmi_data["telemetry"][k]["fresh"] for k in ("process-simulator", "dnp3-outstation")),
            "Stale process or outstation")
    assets = {"PLC-T01", "PLC-P01", "PLC-R01"}
    require({r["asset_id"] for r in data["telemetry"].values()} == assets, "Missing assets")
    for reading in data["telemetry"].values():
        require(reading["fresh"] and reading["source"] == "dnp3-outstation", "Invalid enterprise feed")
        trace = reading["trace_id"]
        stages = ids.request("/api/trace?id=" + urllib.parse.quote(trace))["stages"]
        require(len(stages) == 5 and all(stages.values()), f"Incomplete trace {trace}")
        for stage, row in stages.items():
            require(all(reading[k] == row[k] for k in ("asset_id", "trace_id", "point", "process_session",
                                                       "process_sequence", "sample_time", "value")), f"Mismatch at {stage}")
        report["traces"][reading["asset_id"]] = {"trace_id": trace, "value": reading["value"],
                                                 "stages": len(stages), "age": reading["sample_age_seconds"]}
    for _ in range(8):
        overview = ids.request("/api/overview")
        health = overview["detector"]
        if (health.get("connected") and set(health["assets"]) == assets and all(
                a["state"] == "fresh" and all((a["comparison"] or {}).get(k) == "matched"
                for k in ("reference", "historian")) for a in health["assets"].values())):
            break
        time.sleep(.45)
    else:
        raise RuntimeError("No complete detector comparisons in observation window")
    require(not health["journal_errors"], "Detector journal errors")
    report.update(model_source=health["model_source"], followers=overview["followers"],
                  traffic={k: r.get("monitor_status") for k, r in overview["traffic"].items()},
                  packet_map=ids.request("/api/live-packets")["live"])
    for client, route in sessions:
        client.request("/api/logout", {})
        client.request(route, expected=401)
    if args.audit_command:
        hmi.request("/api/login", {"role": "operator", "password": admin})
        before = hmi.request("/api/state")
        require(before["connected"], "No fresh simulator state")
        existing = before["process_state"]["inlet_open"]
        seen = time.time()
        hmi.request("/api/command", {"command": "set_inlet", "value": existing}, 202)
        for _ in range(10):
            time.sleep(.4)
            current = hmi.request("/api/overview")
            match = next((a for a in current["alerts"] if a.get("rule_id") == "OT-COMMAND-ACCEPTED"
                          and a.get("run_id") == before["run_id"] and a["evidence"].get("command") == "set_inlet"
                          and a["evidence"].get("value") == existing
                          and datetime.fromisoformat(a["timestamp"]).timestamp() >= seen - .25), None)
            if match:
                report["command_audit"] = match["event_id"]
                break
        require("command_audit" in report, "No matching simulator command audit")
        hmi.request("/api/logout", {})
    if args.capture:
        ids.request("/api/login", {"role": "admin", "password": admin})
        capture = ids.request("/api/capture", {"point": "mqtt"}, raw=True)
        require(len(capture) > 40 and capture[:4].hex() in ("d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d"),
                "No complete MQTT PCAP")
        report["mqtt_pcap_bytes"] = len(capture)
        ids.request("/api/logout", {})
    path = ROOT / "reports/live-verification.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
