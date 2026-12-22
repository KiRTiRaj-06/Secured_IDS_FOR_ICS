"""Evaluate lab-only candidate artifacts against labeled readiness sessions."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib

# Keep the wrapper in this module's namespace for existing artifacts saved
# with the trainer as __main__.
from .train_lab_only_models import IsolationWithImputer, frame, metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--models", type=Path, required=True)
    parser.add_argument("--protocol", choices=("dnp3", "mqtt"), action="append")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    manifest = json.loads((args.runs / "manifest.json").read_text())
    report = {"manifest": manifest, "sessions": {}}
    for name in args.protocol or ("dnp3", "mqtt"):
        model = joblib.load(args.models / f"{name}-lab-candidate.joblib")
        columns = model["features"]
        for session in manifest:
            rows = []
            for line in (args.runs / f"{session}.jsonl").read_text(encoding="utf8").splitlines():
                row = json.loads(line)
                if row["protocol"] == name:
                    rows.append(row)
            if session == "dnp3-outage" and name == "dnp3":
                start = manifest[session]["no_poll_start"]
                end = manifest[session]["no_poll_end"]
                report["dnp3_outage_coverage"] = {
                    "seconds": end - start,
                    "windows_during_outage": sum(start <= row["observed_at"] < end for row in rows),
                    "windows_before": sum(row["observed_at"] < start for row in rows),
                    "windows_after": sum(row["observed_at"] >= end for row in rows),
                }
                continue
            if not rows:
                continue
            if any(row.get("window_seconds") != model.get("window_seconds") for row in rows):
                raise ValueError(f"{name}: evaluation windows must match training window size")
            observations = frame(rows, columns)
            labels = [row["label"] == "anomaly" for row in rows]
            isolation = model["isolation"]
            predict = -isolation.score_samples(observations) > model["isolation_cutoff"]
            report["sessions"].setdefault(session, {})[name] = {
                "observations": len(rows), "positives": sum(labels),
                "isolation_forest": metrics(labels, predict),
                "isolation_forest_internal_threshold": metrics(labels, isolation.predict(observations) == -1),
            }
            if model.get("forest") is not None and len(model["forest"].classes_) == 2:
                report["sessions"][session][name]["random_forest"] = metrics(
                    labels, model["forest"].predict(observations))
    path = args.output or args.runs / "comparison-lab-only.json"
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
