"""Package only allowlisted synthetic observations and aggregate findings for review."""
import argparse
import hashlib
import json
from pathlib import Path
import re

from .evidence import read_json_lines
from .measurement import epoch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=Path, default=Path("output/events.jsonl"))
    parser.add_argument("--metrics", type=Path, default=Path("reports/telemetry-comparison.json"))
    parser.add_argument("--folder", type=Path, required=True)
    args = parser.parse_args()
    metrics = json.loads(args.metrics.read_text(encoding="utf-8"))
    if [hashlib.sha256(args.events.read_bytes()).hexdigest()] != list(metrics["input_sha256"].values()):
        raise ValueError("Supply the single unchanged training input")
    rejected = []
    records = read_json_lines(args.events, rejected)
    if rejected:
        raise ValueError("Review rejected records before packaging")
    lines = []
    for row in records:
        if (row.get("source") != "simulated-outstation" or row.get("point") != "tank_level_pct"
                or row.get("scenario") not in {"benign", "replay", "fdi", "flood"}
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", row["run_id"]) or epoch(row["timestamp"]) is None
                or type(row["value"]) not in (float, int) or type(row["sequence"]) is not int):
            raise ValueError("Only synthetic tank data is eligible")
        clean = {k: row[k] for k in ("timestamp", "run_id", "scenario", "source", "point", "value", "sequence")}
        if "label" in row:
            if type(row["label"]) is not int or row["label"] not in (0, 1):
                raise ValueError("Expected a binary label")
            clean["label"] = row["label"]
        lines.append(json.dumps(clean, separators=(",", ":"), allow_nan=False))
    args.folder.mkdir(parents=True, exist_ok=False)
    events = ("\n".join(lines) + "\n").encode()
    (args.folder / "synthetic.jsonl").write_bytes(events)
    summary = {k: metrics[k] for k in ("policy", "features", "sklearn", "threshold", "train_rows",
               "test_rows", "train_run_ids", "test_run_ids", "window_resets", "scope", "explicit_labels")}
    summary["synthetic_sha256"] = hashlib.sha256(events).hexdigest()
    summary["comparisons"] = {k: {"normal_anomaly_matrix": v["confusion_matrix"],
                                  "anomaly": v["report"]["anomaly"]}
                              for k, v in metrics["comparisons"].items()}
    (args.folder / "results.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
