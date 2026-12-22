"""Compare saved candidate models on new labeled lab sessions."""
import argparse
import json
from pathlib import Path

import joblib
import pandas as pd

from .train_lab_packet_models import metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--models", type=Path, required=True, help="Trusted local artifacts from the trainer")
    args = parser.parse_args()
    manifest = json.loads((args.runs / "manifest.json").read_text())
    report = {"manifest": manifest, "sessions": {}}
    for name in ("dnp3", "mqtt"):
        model = joblib.load(args.models / f"{name}-lab-candidate.joblib")
        columns = model["features"]
        for session in manifest:
            rows = [row for line in (args.runs / f"{session}.jsonl").read_text().splitlines()
                    if (row := json.loads(line))["protocol"] == name]
            if session == "dnp3-outage" and name == "dnp3":
                start = manifest[session]["no_poll_start"]
                end = manifest[session]["no_poll_end"]
                report["dnp3_outage_coverage"] = {
                    "seconds": end - start,
                    "windows_during_outage": sum(start <= row["observed_at"] < end for row in rows),
                    "windows_before": sum(row["observed_at"] < start for row in rows),
                    "windows_after": sum(row["observed_at"] >= end for row in rows),
                }
                # A missing observation has no feature vector or model score.
                continue
            if not rows:
                continue
            frame = pd.DataFrame([row["features"] for row in rows]).rename(
                columns={column.strip(): column for column in columns})[columns]
            labels = [row["label"] == "anomaly" for row in rows]
            if any(row.get("window_seconds") != model.get("window_seconds") for row in rows):
                raise ValueError(f"{name}: evaluation windows must match training window size")
            isolation = -model["isolation"].score_samples(frame) > model["isolation_cutoff"]
            report["sessions"].setdefault(session, {})[name] = {
                "observations": len(rows), "positives": sum(labels),
                "isolation_forest": metrics(labels, isolation),
            }
            if model.get("forest") is not None and len(model["forest"].classes_) == 2:
                report["sessions"][session][name]["random_forest"] = metrics(labels, model["forest"].predict(frame))
    (args.runs / "comparison.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
