"""Join an independent HTTP sensor and the BridgeWatch packet map to console receipts."""

import argparse
import hashlib
import json
import logging
import re
import sqlite3
import time
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import sklearn
from sklearn.ensemble import IsolationForest


ROOT = Path("/evidence")
OUTPUT = Path("/analysis")
BASELINE = OUTPUT / "baseline.json"
HISTORY = "file:/history/history.sqlite3?mode=ro"
FEATURES = ["response_bytes", "request_packets", "response_packets",
            "request_wire_bytes", "response_wire_bytes", "elapsed_us"]
THRESHOLD = 0.5  # IsolationForest's automatic offset, expressed as positive anomaly score.
OBSERVED = 9000100
POLICY = {9000101: "Unexpected method", 9000102: "Unexpected status"}
RUN = re.compile("[0-9a-f]{32}")


def save(path, data):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, allow_nan=False), encoding="utf-8")
    temp.replace(path)


def read_history(ids=None):
    with closing(sqlite3.connect(HISTORY, uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        sql = "SELECT id,case_id,started,ended,status,console_ip,mode FROM experiments "
        if ids:
            rows = db.execute(sql + "WHERE id IN (" + ",".join("?" for _ in ids) + ")", ids)
        else:
            rows = db.execute(sql + "ORDER BY rowid DESC LIMIT 100")
        runs = []
        for row in rows:
            if not RUN.fullmatch(row["id"]):
                continue
            receipts = db.execute("SELECT * FROM receipts WHERE experiment_id=? ORDER BY step", (row["id"],))
            runs.append(dict(row, receipts=[dict(r) for r in receipts]))
        return runs


def read_sensor(runs):
    """Index only the EVE flow/transaction pairs in the relevant UTC day files."""
    days = {datetime.fromtimestamp(r["received"] + offset, timezone.utc).date()
            for run in runs for r in run["receipts"] for offset in (-2, 2)}
    events = defaultdict(list)
    wanted = {f"/receipt/{run['id']}/{r['step']}" for run in runs for r in run["receipts"]}
    for day in days:
        path = ROOT / "experiment-sensor" / f"eve-{day}.json"
        if not path.is_file():
            continue
        with path.open("rb") as stream:
            for line in stream:
                try:
                    event = json.loads(line)
                    if event.get("proto") != "TCP" or event.get("event_type") not in ("http", "alert"):
                        continue
                    if event["event_type"] == "http" and event["http"]["url"] not in wanted:
                        continue
                    if event["event_type"] == "alert" and type(event["alert"]["signature_id"]) is not int:
                        continue
                    event["at"] = datetime.fromisoformat(event["timestamp"]).timestamp()
                    events[event["flow_id"], event["tx_id"]].append(event)
                except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
                    continue
    indexed = defaultdict(list)
    for group in events.values():
        for event in group:
            if event["event_type"] == "http":
                indexed[event.get("http", {}).get("url")].append((event, group))
    return indexed


def map_evidence(receipt, packets):
    peer = (receipt["source"], receipt["destination"], receipt["source_port"], receipt.get("destination_port") or 8080)
    reverse = (peer[1], peer[0], peer[3], peer[2])
    matches = []
    for (session, seq), packet in packets.items():
        if not receipt["sent"] - 0.1 <= packet[1] / 1000 <= receipt["received"] + 1:
            continue
        if tuple(packet[7:11]) in (peer, reverse):
            matches.append((session, seq, packet))
    if not matches:
        return None
    first = min(matches, key=lambda item: item[2][1])
    outbound = sum(tuple(p[7:11]) == peer for _, _, p in matches)
    return {"session": first[0], "first_sequence": first[1], "outbound": outbound,
            "inbound": len(matches) - outbound}


def correlate(receipt, sensor, packets):
    result = dict(receipt, packet_map=map_evidence(receipt, packets), rule=None, ml=None, score=None,
                  reason="No matching Suricata HTTP transaction")
    uri = f"/receipt/{receipt['experiment_id']}/{receipt['step']}"
    peer = (receipt["source"], receipt["source_port"], receipt["destination"], receipt.get("destination_port") or 8080)
    matches = []
    for event, group in sensor.get(uri, []):
        observed = (event.get("src_ip"), event.get("src_port"), event.get("dest_ip"), event.get("dest_port"))
        if observed == peer and abs(event["at"] - receipt["received"]) <= 1:
            matches.append((event, group))
    if len(matches) != 1:
        if matches:
            result["reason"] = "Ambiguous HTTP transactions"
        return result

    event, group = matches[0]
    http = event["http"]
    alerts = {}
    for row in group:
        if row["event_type"] != "alert" or abs(row["at"] - event["at"]) > 2:
            continue
        endpoints = (row.get("src_ip"), row.get("src_port"), row.get("dest_ip"), row.get("dest_port"))
        if endpoints in (peer, peer[2:] + peer[:2]):
            alerts[row["alert"]["signature_id"]] = row
    result.update(flow_id=str(event["flow_id"]), tx_id=event["tx_id"], timestamp=event["timestamp"],
                  destination_port=event["dest_port"],
                  sids=sorted(alerts), method=http.get("http_method"), status=http.get("status"))
    if OBSERVED not in alerts or not result["method"] or not result["status"]:
        result["reason"] = "Incomplete sensor evidence"
        return result
    violations = [name for sid, name in POLICY.items() if sid in alerts]
    if result["method"] != "GET" and 9000101 not in alerts:
        violations.append("Unexpected method")
    if result["status"] != 200 and 9000102 not in alerts:
        violations.append("Unexpected status")
    result.update(rule=bool(violations), violations=violations, reason=None)
    try:
        flow = alerts[OBSERVED]["flow"]
        elapsed = round((event["at"] - datetime.fromisoformat(flow["start"]).timestamp()) * 1e6)
        values = [http["length"], flow["pkts_toserver"], flow["pkts_toclient"],
                  flow["bytes_toserver"], flow["bytes_toclient"], elapsed]
        if not all(type(x) is int and 0 <= x <= 2**40 for x in values):
            raise ValueError
        result["features"] = values
    except (KeyError, TypeError, ValueError, OverflowError):
        result["reason"] = "Incomplete flow features"
    return result


def calibrate(ids):
    runs = read_history(ids)
    if len(runs) != len(ids) or len(runs) < 8:
        raise ValueError("Select at least eight distinct completed benign runs")
    sensor = read_sensor(runs)
    vectors = {}
    for run in runs:
        if run["status"] != "completed" or len(run["receipts"]) != 4:
            raise ValueError("Incomplete calibration run " + run["id"])
        rows = [correlate(r, sensor, {}) for r in run["receipts"]]
        if any(r["rule"] is not False or "features" not in r for r in rows):
            raise ValueError("Missing or flagged calibration evidence for " + run["id"])
        vectors[run["id"]] = [r["features"] for r in rows]
    data = dict(vectors=vectors, features=FEATURES, version=sklearn.__version__,
                cutoff=max(run["ended"] for run in runs), threshold=THRESHOLD, seed=42)
    save(BASELINE, data)
    print(f"Saved {len(vectors)} calibration runs. Restart experiment-analysis to load.")


def load_model():
    if not BASELINE.exists():
        return None, None
    raw = BASELINE.read_bytes()
    data = json.loads(raw)
    if data["features"] != FEATURES or data["version"] != sklearn.__version__:
        raise ValueError("HTTP baseline requires recalibration for this version")
    rows = [row for group in data["vectors"].values() for row in group]
    model = IsolationForest(n_estimators=100, random_state=data["seed"], n_jobs=1).fit(rows)
    metadata = dict(algorithm="Isolation Forest", version=data["version"], features=FEATURES,
                    ids=list(data["vectors"]), samples=len(rows), cutoff=data["cutoff"],
                    threshold=data["threshold"], sha256=hashlib.sha256(raw).hexdigest())
    return model, metadata


def evaluate(run, sensor, packets, model, metadata):
    rows = [correlate(r, sensor, packets) for r in run["receipts"]]
    reason = None
    if metadata is None:
        reason = "No HTTP baseline"
    elif run["id"] in metadata["ids"]:
        reason = "Calibration run"
    elif run["started"] <= metadata["cutoff"]:
        reason = "Predates baseline"
    eligible = [row for row in rows if row.get("features")]
    if not reason and eligible:
        scores = -model.score_samples([row["features"] for row in eligible])
        for row, score in zip(eligible, scores):
            row.update(score=float(score), ml=bool(score > metadata["threshold"]))
    paired = [row for row in rows if row["rule"] is not None and row["ml"] is not None]
    summary = dict(paired=len(paired), rule_flags=sum(r["rule"] for r in paired),
                   ml_flags=sum(r["ml"] for r in paired),
                   agree=sum(r["ml"] == r["rule"] for r in paired))
    if run.get("mode") == "denied-receipt" and not reason:
        reason = "Receiver policy validation"
    return dict(run, receipts=rows, summary=summary, model=metadata, exclusion=reason, updated=time.time())


def collect_packets(buffer):
    try:
        feed = json.loads((ROOT / "live-packets.json").read_bytes())
        for packet in feed["events"]:
            if (packet[4:6] == ["experiment-net", "HTTP"]
                    and set(packet[2:4]) == {"ics-attack-console", "ics-experiment-receiver"}):
                buffer[feed["session"], packet[0]] = packet
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        pass
    cutoff = (time.time() - 45) * 1000
    return {key: packet for key, packet in buffer.items() if packet[1] > cutoff}


def monitor():
    try:
        model, metadata = load_model()
    except (OSError, ValueError, KeyError, TypeError):
        logging.exception("HTTP model unavailable")
        model = metadata = None
    packets = {}
    finalized = set()
    while True:
        try:
            packets = collect_packets(packets)
            runs = read_history()
            pending = [r for r in runs if r["id"] not in finalized]
            if pending:
                sensor = read_sensor(pending)
                for run in pending:
                    path = OUTPUT / (run["id"] + ".json")
                    try:
                        old = json.loads(path.read_bytes())
                    except (FileNotFoundError, ValueError):
                        old = None
                    # Keep historical decisions tied to the baseline used at observation time.
                    if (old and old.get("finalized") and old.get("id") == run["id"]
                            and old.get("status") == run["status"]):
                        finalized.add(run["id"])
                        continue
                    report = evaluate(run, sensor, packets, model, metadata)
                    if old:
                        for row in report["receipts"]:
                            previous = next((r for r in old["receipts"] if r["step"] == row["step"]), None)
                            if (previous and previous.get("packet_map") and not row["packet_map"]
                                    and all(previous.get(k) == row[k] for k in
                                            ("experiment_id", "source", "source_port", "destination", "received"))):
                                row["packet_map"] = previous["packet_map"]
                    report["finalized"] = bool(run["ended"] and time.time() - run["ended"] > 12)
                    save(path, report)
                    if report["finalized"]:
                        finalized.add(run["id"])
                finalized.intersection_update(r["id"] for r in runs)
            save(OUTPUT / "status.json", {"timestamp": time.time(), "model": model is not None})
        except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
            logging.exception("Retrying experiment analysis")
        time.sleep(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--calibrate", nargs="+", metavar="BENIGN_RUN_ID")
    args = parser.parse_args()
    if args.calibrate:
        calibrate(args.calibrate)
    else:
        monitor()
