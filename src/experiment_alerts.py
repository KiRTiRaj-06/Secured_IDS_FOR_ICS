"""Forward live HTTP sensor evidence without replaying historical experiments."""
import hashlib
import json
import re
import time

RECEIPT = re.compile(r"/receipt/([a-f0-9]{32})/([1-4])")
ML_RULE = "OT-HTTP-ML-001"
OBSERVED = "SURICATA-9000100"


def event(run, step, flow, tx, timestamp, source, destination, rule,
          source_port=None, destination_port=None, **extra):
    key = f"{run}/{step}/{flow}/{tx}/{rule}"
    return dict(schema_version=1, event_id=hashlib.sha256(key.encode()).hexdigest()[:32],
                timestamp=timestamp, run_id=run, source=source, destination=destination,
                sensor="python-ids" if rule == ML_RULE else "suricata", protocol="http",
                rule_id=rule, severity="low" if rule == OBSERVED else "medium",
                source_port=source_port, destination_port=destination_port, transport="TCP",
                evidence=dict(step=step, flow_id=str(flow), tx_id=tx,
                              source_port=source_port, destination_port=destination_port, **extra))


def sensor_event(row):
    if row.get("event_type") != "alert":
        return
    sid = row["alert"]["signature_id"]
    match = RECEIPT.fullmatch(row.get("http", {}).get("url", ""))
    if not match or sid not in (9000100, 9000101, 9000102):
        return
    packet_source, packet_destination = row["src_ip"], row["dest_ip"]
    packet_source_port, packet_destination_port = row["src_port"], row.get("dest_port")
    # Response signatures describe the same client-initiated connection.
    reverse = row.get("direction") == "to_client" or packet_source_port == 8080
    source, destination = (packet_destination, packet_source) if reverse else (packet_source, packet_destination)
    source_port, destination_port = (packet_destination_port, packet_source_port) if reverse else (packet_source_port, packet_destination_port)
    result = event(match[1], int(match[2]), row["flow_id"], row["tx_id"], row["timestamp"],
                 source, destination, f"SURICATA-{sid}", source_port, destination_port,
                 signature=row["alert"]["signature"], packet_source=packet_source,
                 packet_source_port=packet_source_port, packet_destination=packet_destination,
                 packet_destination_port=packet_destination_port)
    http = row.get("http", {})
    if isinstance(http.get("status"), int):
        result["status"] = http["status"]
    if isinstance(http.get("http_method"), str):
        result["method"] = http["http_method"]
    return result


def model_events(run):
    if (run.get("exclusion") and run["exclusion"] != "Receiver policy validation") or not run.get("model"):
        return
    model = run["model"]
    for row in run["receipts"]:
        if row.get("ml") is True and row["score"] > model["threshold"]:
            yield event(run["id"], row["step"], row["flow_id"], row["tx_id"], row["timestamp"],
                        row["source"], row["destination"], ML_RULE, score=row["score"],
                        threshold=model["threshold"], baseline=model["sha256"],
                        source_port=row["source_port"], destination_port=row.get("destination_port"))


class Router:
    def __init__(self, root):
        self.sensor = root / "experiment-sensor"
        self.analysis = root / "experiment-analysis"
        self.path = root / "health" / "experiment-router.json"
        if self.path.exists():
            self.state = json.loads(self.path.read_bytes())
        else:
            self.state = dict(since=time.time(), offsets={p.name: p.stat().st_size
                              for p in self.sensor.glob("eve-*.json")}, done=[], ids=[])
            self.save()

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(".tmp")
        temp.write_text(json.dumps(self.state), encoding="utf-8")
        temp.replace(self.path)

    def poll(self, write):
        changed = False

        def emit(record):
            if record and record["event_id"] not in self.state["ids"]:
                write(record)
                self.state["ids"] = (self.state["ids"] + [record["event_id"]])[-2048:]

        offsets = self.state["offsets"]
        for path in sorted(self.sensor.glob("eve-*.json")):
            size = path.stat().st_size
            offset = offsets.get(path.name, 0)
            if size == offset:
                continue
            with path.open("rb") as stream:
                stream.seek(offset if offset < size else 0)
                for _ in range(500):
                    raw = stream.readline()
                    if not raw.endswith(b"\n"):
                        break
                    try:
                        emit(sensor_event(json.loads(raw)))
                    except (ValueError, KeyError, TypeError, AttributeError):
                        print("Skipping invalid experiment sensor record", flush=True)
                    offsets[path.name] = stream.tell()
                    changed = True
        for path in self.analysis.glob("*.json"):
            if not re.fullmatch("[0-9a-f]{32}", path.stem) or path.stem in self.state["done"]:
                continue
            try:
                run = json.loads(path.read_bytes())
                if not run.get("finalized") or run["id"] != path.stem:
                    continue
                if run["started"] >= self.state["since"]:
                    for record in model_events(run):
                        emit(record)
            except (ValueError, KeyError, TypeError, AttributeError):
                print(f"Invalid experiment analysis {path.name}", flush=True)
                continue
            self.state["done"].append(path.stem)
            changed = True
        if changed:
            self.save()


def lines(path, contains=None):
    for file in (path.with_name(path.name + ".previous"), path):
        if file.is_file():
            with file.open("rb") as stream:
                for raw in stream:
                    if contains and contains not in raw:
                        continue
                    try:
                        obj = json.loads(raw)
                        if isinstance(obj, dict):
                            yield obj
                    except ValueError:
                        continue


def correlate(feed, confirmations, run_ids):
    proofs = {(r["event_id"], r["rule_id"]): r["document"] for r in lines(confirmations)
              if r.get("document") and r.get("event_id") and r.get("rule_id")}
    result = {run: {} for run in run_ids}
    needle = next(iter(result)).encode() if len(result) == 1 else None
    for row in lines(feed, needle):
        run = row.get("run_id")
        if isinstance(run, str) and run in result and row.get("event_id") and row.get("rule_id"):
            key = row["event_id"], row["rule_id"]
            result[run][key] = dict(event_id=key[0], rule_id=key[1], document=proofs.get(key),
                                    step=(row.get("evidence") or {}).get("step"),
                                    source=row.get("source_ip") or row.get("source"),
                                    destination=row.get("destination_ip") or row.get("destination"),
                                    source_port=row.get("source_port"),
                                    destination_port=row.get("destination_port"), protocol=row.get("protocol"))
    return {run: list(events.values()) for run, events in result.items()}
