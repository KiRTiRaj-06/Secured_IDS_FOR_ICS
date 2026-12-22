"""Score fixed-window DNP3 candidates against reserved periods and fresh traffic."""
import argparse
import json
import time
from collections import defaultdict
from pathlib import Path

import joblib

from .dnp3_reference import packet_windows
from .packet_features import dnp3_features
from .train_lab_only_models import frame


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--captures", type=Path, required=True)
    parser.add_argument("--status", type=Path, required=True)
    parser.add_argument("--study", type=Path, required=True)
    parser.add_argument("--runs", nargs="*", type=Path, default=[])
    parser.add_argument("--since", type=float, required=True, help="Start of the fresh normal run")
    args = parser.parse_args()
    model = joblib.load(args.study / "model/dnp3-lab-candidate.joblib")
    width = model["window_seconds"]
    evidence = json.loads(args.status.read_text())["dnp3"]["observation"]
    connection = evidence["source"], evidence["source_port"], evidence["destination"]
    reference = [json.loads(line) for line in (args.study / "reference.jsonl").read_text().splitlines()]
    if not width or any(row["window_seconds"] != width for row in reference):
        raise ValueError("Model and reference window sizes must agree")
    if args.since < max(row["observed_at"] for row in reference):
        raise ValueError("Fresh observations must follow the reference capture")
    reserved = {row["observed_at"] for row in reference}
    periods = []
    for folder in args.runs:
        for name in ("operator", "reconnect"):
            timestamps = [json.loads(line)["observed_at"]
                          for line in (folder / f"{name}.jsonl").read_text().splitlines()]
            if timestamps:
                periods.append((min(timestamps), max(timestamps), name, folder.name))

    groups = defaultdict(list)
    until = time.time()
    for start, key, frames in packet_windows(args.captures, connection, until,
                                            across_reconnects=True, window_seconds=width):
        end = start + width
        if end in reserved:
            continue
        if start >= args.since:
            name, session = "fresh", "fresh"
        else:
            period = next((p for p in periods if p[0] <= start and end <= p[1]), None)
            if period is None:
                continue
            _, _, name, session = period
        groups[name].append({"session": session, "observed_at": end, "source_port": key[1],
                             "features": dnp3_features(frames)})
        # Offline sensitivity check only. Withhold six seconds of observations
        # from the middle of each fresh window and recompute every feature.
        if name == "fresh":
            middle = (start + width / 2) * 1_000_000
            reduced = [row for row in frames if abs(row[0] - middle) >= 3_000_000]
            if len({row[1] for row in reduced}) == 2 and reduced[-1][0] > reduced[0][0]:
                groups["synthetic_gap"].append({"session": session, "observed_at": end,
                                                "features": dnp3_features(reduced)})
    if not groups["fresh"]:
        raise ValueError("No complete fresh windows yet. Check capture activity and the start time.")
    report = {"window_seconds": width, "since": args.since, "until": until,
              "cutoff": model["isolation_cutoff"], "groups": {}}
    for name, rows in groups.items():
        scores = -model["isolation"].score_samples(frame(rows, model["features"]))
        flags = scores > model["isolation_cutoff"]
        report["groups"][name] = {"windows": len(rows), "flagged": int(flags.sum()),
                                  "sessions": sorted({row["session"] for row in rows})}
        for row, score, flagged in zip(rows, scores, flags):
            row.update(group=name, score=float(score), flagged=bool(flagged))
    with (args.study / "validation.jsonl").open("w", encoding="utf8") as stream:
        for rows in groups.values():
            for row in rows:
                stream.write(json.dumps(row) + "\n")
    (args.study / "validation.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
