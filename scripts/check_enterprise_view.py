"""Check the enterprise path from the IT-only container. Read viewer login JSON on stdin."""
import http.cookiejar
import json
import socket
import ssl
import sys
import urllib.error
import urllib.request

def main():
    rtu_ip, ca_path = sys.argv[1:]
    session = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_path)),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )
    def request(path, payload=None):
        req = urllib.request.Request("https://enterprise-proxy:8443" + path,
                                     data=json.dumps(payload).encode() if payload else None,
                                     headers={"Content-Type": "application/json", "Origin": "https://enterprise-proxy:8443"})
        try:
            with session.open(req, timeout=5) as resp:
                return resp.status, json.load(resp)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get("X-Request-ID")

    if request("/api/telemetry")[0] != 401:
        raise SystemExit("Expected 401 for guest telemetry")
    status, login = request("/api/login", json.load(sys.stdin))
    if status != 200 or login.get("role") != "viewer":
        raise SystemExit("Viewer authentication failed")
    status, body = request("/api/telemetry")
    if status != 200:
        raise SystemExit("Authenticated telemetry request failed")
    tank = next((r for r in body["telemetry"].values() if r.get("asset_id") == "PLC-T01"), {})
    if not tank.get("fresh") or not tank.get("trace_id"):
        raise SystemExit("Gateway returned no fresh tank observation")
    denied, request_id = request("/api/admin/status")
    if denied != 403 or not request_id:
        raise SystemExit("Unexpected access to restricted route")
    try:
        with socket.create_connection((rtu_ip, 20000), timeout=3):
            raise SystemExit("FAIL: direct IT-to-RTU TCP connection succeeded")
    except (TimeoutError, ConnectionRefusedError, OSError) as exc:
        print(json.dumps({"guest_status":401, "viewer_status":200, "restricted_status":403, "request_id":request_id,
                          "asset":"PLC-T01", "value":tank["value"], "trace_id":tank["trace_id"],
                          "direct_rtu_result":str(exc)}))

if __name__ == "__main__":
    main()
