"""Build a paired measurement dataset from application receipts, without network access."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from .evidence import read_json_lines
from .measurement import epoch
from .training_assets import ASSET_BY_ID

STAGES = ("L3-historian-commit", "L3-mqtt-publish", "L2-hmi-receive",
          "L35-dmz-receive", "L4-dashboard-api")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flow", type=Path, default=Path("output/flow/live"))
    parser.add_argument("--run-id", required=True, help="Polling master session")
    parser.add_argument("--training", type=Path, help="Optional new JSONL of labeled, timely tank observations")
    parser.add_argument("--scenario", help="Scenario ID from the independent run record")
    parser.add_argument("--labels", type=Path, help="Independent ground truth JSONL with trace_id and binary label")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.training and (not args.scenario or not args.labels):
        raise ValueError("Training export requires independent labels and scenario")
    training = []
    prefix = args.run_id + ":"
    references, traces, labels, hashes, rejected = {}, {}, {}, {}, []
    conflicts = set()
    if args.labels:
        for row in read_json_lines(args.labels, rejected):
            key, label = row["trace_id"], row["label"]
            if key in labels or not key.startswith(prefix) or type(label) is not int or label not in (0, 1):
                raise ValueError("Duplicate, foreign or invalid label")
            labels[key] = label
        if rejected:
            raise ValueError("Incomplete labels")
    for path in sorted(args.flow.glob("*.jsonl")):
        hashes[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
        for row in read_json_lines(path, rejected):
            trace, asset = row.get("trace_id"), row.get("asset_id")
            if asset not in ASSET_BY_ID or row.get("point") != ASSET_BY_ID[asset]["point"]:
                continue
            stage = row.get("stage")
            if not isinstance(stage, str) or stage != path.stem:
                continue
            stage = stage.removesuffix("-" + asset)
            if stage == "process-reference" and row.get("process_session"):
                key = (asset, row["process_session"], row["sequence"])
                if key in references and references[key]["value"] != row["value"]:
                    conflicts.add(key)
                references.setdefault(key, row)
            elif (stage in STAGES and row.get("source") == "dnp3-outstation"
                  and isinstance(trace, str) and trace.startswith(prefix)):
                record = traces.setdefault(trace, {})
                if stage in record and any(record[stage].get(k) != row.get(k) for k in
                                           ("value", "asset_id", "process_session", "process_sequence", "sample_time")):
                    conflicts.add(trace)
                record.setdefault(stage, row)
    if not traces or labels.keys() - traces.keys():
        raise ValueError("No traces for the requested run or unmatched labels")
    counts = Counter()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as out:
        for trace, stages in sorted(traces.items()):
            origin = next(stages[s] for s in STAGES if s in stages)
            key = origin["asset_id"], origin.get("process_session"), origin.get("process_sequence")
            ref = references.get(key)
            stamp = epoch(origin.get("sample_time"))
            ref_stamp = epoch(ref.get("timestamp")) if ref else None
            if (key in conflicts or ref_stamp is None or stamp is None or abs(ref_stamp - stamp) > .01):
                ref = None
            fields = ("asset_id", "point", "process_session", "process_sequence", "sample_time", "value")
            disagreement = trace in conflicts or any(
                any(row.get(k) != origin.get(k) for k in fields) for row in stages.values())
            record = {k: origin.get(k) for k in fields}
            # Preserve the detector-side comparison target separately from the committed origin.
            record["historian_value"] = stages.get("L3-historian-commit", {}).get("value")
            record.update(trace_id=trace, run_id=args.run_id, sequence=origin.get("sequence"),
                          source=origin["source"], timestamp=origin.get("timestamp"),
                          reference_value=ref["value"] if ref else None, label=labels.get(trace),
                          stages={name: {"time": row["observed_at"], "value": row["value"]}
                                  for name, row in stages.items()}, disagreement=disagreement)
            start = epoch(stages.get(STAGES[0], {}).get("observed_at"))
            stop = epoch(stages.get(STAGES[-1], {}).get("observed_at"))
            record["commit_to_api_seconds"] = round(stop - start, 6) if None not in (start, stop) else None
            if args.training and origin["asset_id"] == "PLC-T01":
                receipt = stages.get("L2-hmi-receive")
                arrival = epoch(receipt.get("observed_at")) if receipt else None
                if (not disagreement and key[1] and key[2] and trace in labels and stamp is not None
                        and arrival is not None and -2 <= arrival - stamp <= 15 and epoch(origin.get("timestamp"))):
                    training.append({**record, "scenario": args.scenario})
            counts["total"] += 1
            counts["all_five_stages"] += len(stages) == len(STAGES)
            counts["four_before_api"] += all(s in stages for s in STAGES[:-1])
            counts["value_or_identity_conflicts"] += disagreement
            counts["matched_reference"] += ref is not None
            counts["reference_mismatch"] += bool(ref and abs(ref["value"] - origin["value"]) > .05)
            counts["labeled"] += trace in labels
            out.write(json.dumps(record, allow_nan=False) + "\n")
    if args.training:
        args.training.parent.mkdir(parents=True, exist_ok=True)
        with args.training.open("x", encoding="utf-8") as stream:
            for item in sorted(training, key=lambda row: epoch(row["timestamp"])):
                stream.write(json.dumps(item, allow_nan=False) + "\n")
        counts["training_rows"] = len(training)
    summary = {"run_id": args.run_id, "counts": counts, "rejected": rejected, "inputs_sha256": hashes,
               "label_sha256": hashlib.sha256(args.labels.read_bytes()).hexdigest() if args.labels else None,
               "output_sha256": hashlib.sha256(args.output.read_bytes()).hexdigest(),
               "scope": "Application receipts. Missing API polls cannot establish packet loss. Null labels are unknown."}
    args.output.with_suffix(".summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(counts))


if __name__ == "__main__":
    main()
