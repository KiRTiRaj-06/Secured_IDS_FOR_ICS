"""Evaluate a frozen DNP3 candidate on complete live timing trials."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import joblib

from .dnp3_capture import capture_records, segment
from .dnp3_reference import packet_windows
from .packet_features import dnp3_features
from .train_lab_only_models import frame


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def extract(folder, trial, case, width):
    start, end = trial["start"], trial["end"]
    paths = sorted((folder / case).glob("dnp3.pcap[0-9]"))
    counts = Counter()
    keys = set()
    for path in paths:
        for at, packet in capture_records(path, {}, 0):
            item = segment(packet)
            if item and start <= at / 1e6 < end:
                counts[(at // 1000000) // width * width] += 1
                keys.add(item[0])
    if len(keys) != 1:
        raise ValueError(f"{folder.name}/{case}: expected one active connection, saw {keys}")
    windows = packet_windows(folder / case, keys.pop(), trial["plant_end"][0], window_seconds=width)
    rows = []
    for t, key, frames in windows:
        if t < start or t + width > end:
            continue
        functions = Counter(f[3] for f in frames)
        rows.append(dict(trial["cases"][case], protocol="dnp3", session=f"{folder.name}/{case}",
                         case=case, connection=key, observed_at=t + width, window_seconds=width,
                         tcp_payload_packets=counts[t], frames=len(frames), reads=functions[1],
                         unsolicited=functions[130], functions=dict(functions), features=dnp3_features(frames)))
    if [r["observed_at"] for r in rows] != list(range(start + width, end + 1, width)):
        raise ValueError(f"{folder.name}/{case}: incomplete bidirectional windows")
    return rows, {path.name: sha256(path) for path in paths}


def summarize(rows):
    totals = {field: sum(row[field] for row in rows)
              for field in ("tcp_payload_packets", "frames", "reads", "unsolicited", "flagged")}
    return dict(totals, windows=len(rows), min_score=min(r["score"] for r in rows),
                max_score=max(r["score"] for r in rows))


def shadow(study, data, model, until):
    prior = json.loads((study.parent / "validation.json").read_text())
    evidence = json.loads((data / "health/packet-ml/status.json").read_text())["dnp3"]["observation"]
    key = evidence["source"], evidence["source_port"], evidence["destination"]
    windows = packet_windows(data / "captures", key, until, across_reconnects=True, window_seconds=15)
    rows = [{"observed_at": t + 15, "connection": conn, "label": "unverified",
             "features": dnp3_features(frames)} for t, conn, frames in windows if t >= prior["until"]]
    if not rows:
        raise ValueError("No recent main lab traffic left in the capture ring")
    scores = -model["isolation"].score_samples(frame(rows, model["features"]))
    for row, score in zip(rows, scores, strict=True):
        row.update(score=float(score), flagged=bool(score > model["isolation_cutoff"]))
    (study / "shadow.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    print("Main lab (unverified)", len(rows), "windows,", sum(r["flagged"] for r in rows), "flags")


def evaluate(study, data=None):
    path = study.parent / "model/dnp3-lab-candidate.joblib"
    model = joblib.load(path)
    digest = sha256(path)
    width, cutoff = model["window_seconds"], model["isolation_cutoff"]
    latest = max(json.loads(line)["observed_at"] for line in
                 (study.parent / "reference.jsonl").read_text().splitlines())
    rows, hashes, ends = [], {}, []
    for folder in sorted(study.glob("run-*")):
        trial = json.loads((folder / "trial.json").read_text())
        if trial["model_sha256"] != digest or width != 15 or trial["start"] < latest:
            raise ValueError("Model changed, window size mismatch or overlapping reference data")
        if not trial["plant_start"][0] < trial["start"] < trial["end"] < trial["plant_end"][0]:
            raise ValueError("Incomplete plant observation")
        ends.append(trial["end"])
        counts = {}
        for case in trial["cases"]:
            samples, files = extract(folder, trial, case, width)
            counts[case] = Counter({k: sum(row[k] for row in samples) for k in ("reads", "unsolicited")})
            rows.extend(samples)
            hashes[f"{folder.name}/{case}"] = files
        for case, field in (("poll", "reads"), ("update", "unsolicited")):
            if not counts["slow-" + case][field] < counts["normal"][field] < counts["fast-" + case][field]:
                raise ValueError(f"{folder.name}: packet counts do not confirm {case} changes")
    scores = -model["isolation"].score_samples(frame(rows, model["features"]))
    for row, score in zip(rows, scores, strict=True):
        row.update(score=float(score), flagged=bool(score > cutoff))
    cases = sorted({r["case"] for r in rows})
    report = dict(model_sha256=digest, cutoff=cutoff, window_seconds=width, captures=hashes,
                  cases={case: summarize([r for r in rows if r["case"] == case]) for case in cases},
                  sessions={s: summarize([r for r in rows if r["session"] == s]) for s in hashes})
    positive = [r for r in rows if r["label"] == "anomaly"]
    negative = [r for r in rows if r["label"] == "normal"]
    tp, fp = sum(r["flagged"] for r in positive), sum(r["flagged"] for r in negative)
    report["confusion"] = dict(tp=tp, fp=fp, fn=len(positive)-tp, tn=len(negative)-fp)
    (study / "labeled.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (study / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["confusion"])
    for case, stats in report["cases"].items():
        print(case, stats)
    if data:
        shadow(study, data, model, max(ends))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("study", type=Path)
    parser.add_argument("--main-lab", type=Path, help="Optional output directory with live capture ring")
    args = parser.parse_args()
    evaluate(args.study, args.main_lab)
