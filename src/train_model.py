"""Compare rules and a Random Forest on the same held-out telemetry runs."""
import argparse
import hashlib
import json
import random
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path

import joblib
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

from .evidence import read_json_lines, synthetic_label
from .measurement import epoch
from .mqtt_security import telemetry
from .policy import load_policy
from .telemetry_features import FEATURES, TelemetryWindow


def load_events(paths, policy):
    groups = defaultdict(list)
    rejected = []
    for path in paths:
        for row in read_json_lines(path, rejected):
            if not row.get("run_id") or not row.get("scenario") or epoch(row.get("timestamp")) is None:
                raise ValueError("Each record needs a run ID, scenario and timestamp with offset")
            if row.get("point") != "tank_level_pct" or row.get("source") not in {"simulated-outstation", "dnp3-outstation"}:
                raise ValueError("Supply a single source of tank measurements")
            topic = "historian" if row["source"] == "dnp3-outstation" else "simulated"
            telemetry(json.dumps(row).encode(), "ot/lab/telemetry/" + topic)
            groups[row["run_id"]].append(row)
    if rejected:
        raise ValueError(f"Refusing partial training input. First rejection {rejected[0]}")
    if len({event["source"] for group in groups.values() for event in group}) != 1:
        raise ValueError("Require one telemetry source per model")
    field_sessions = {}
    samples = []
    resets = []
    for run, group in sorted(groups.items()):
        if len({row["scenario"] for row in group}) != 1:
            raise ValueError(f"Mixed scenarios in {run}")
        window = TelemetryWindow(policy)
        last = None
        position = 0
        for row in sorted(group, key=lambda item: epoch(item["timestamp"])):
            synthetic = row["source"] == "simulated-outstation"
            if not synthetic:
                session = row.get("process_session")
                if not session or not row.get("process_sequence") or epoch(row.get("sample_time")) is None:
                    raise ValueError("Field training requires explicit observation identity")
                if field_sessions.setdefault(session, run) != run:
                    raise ValueError("One process session spans multiple master IDs. Group it before training.")
            if last and (last.get("process_session") != row.get("process_session") or
                         (synthetic and "label" not in row and
                          (epoch(row["timestamp"]) - epoch(last["timestamp"]) > 5 or
                           row["sequence"] == 1 and last["sequence"] > 1))):
                window = TelemetryWindow(policy)
                position = 0
                resets.append(run)
            position += 1
            label = row.get("label")
            if "label" not in row and synthetic and row["scenario"] in {"benign", "fdi", "replay", "flood"}:
                label = synthetic_label(row, position)
            if type(label) is not int or label not in (0, 1):
                raise ValueError(f"Explicit binary ground truth required for {run}")
            vector, hits = window.observe(row)
            samples.append({"run": run, "scenario": row["scenario"], "source": row["source"],
                            "explicit": "label" in row, "label": label, "x": vector, "rules": int(bool(hits))})
            last = row
    return samples, resets


def scores(rows, predictions):
    y = [row["label"] for row in rows]
    return {"confusion_matrix": confusion_matrix(y, predictions, labels=[0, 1]).tolist(),
            "report": classification_report(y, predictions, labels=[0, 1], target_names=["normal", "anomaly"],
                                             zero_division=0, output_dict=True)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path)
    parser.add_argument("--model", type=Path, default=Path("models/telemetry-candidate.joblib"))
    parser.add_argument("--metrics", type=Path, default=Path("reports/telemetry-comparison.json"))
    args = parser.parse_args()
    policy = load_policy()
    rows, resets = load_events(args.inputs, policy)
    runs = defaultdict(set)
    for row in rows:
        runs[row["scenario"]].add(row["run"])
    rng = random.Random(42)
    held = set()
    for scenario, ids in sorted(runs.items()):
        if len(ids) < 2:
            raise ValueError(f"Need two or more runs for {scenario}")
        held.update(rng.sample(sorted(ids), max(1, round(len(ids) / 4))))
    train = [row for row in rows if row["run"] not in held]
    test = [row for row in rows if row["run"] in held]
    if any({row["label"] for row in part} != {0, 1} for part in (train, test)):
        raise ValueError("Both classes required in each partition")
    model = RandomForestClassifier(n_estimators=250, min_samples_leaf=2, class_weight="balanced",
                                   random_state=42, n_jobs=1)
    model.fit([row["x"] for row in train], [row["label"] for row in train])
    threshold = 0.5
    forest = [int(score >= threshold) for score in model.predict_proba([row["x"] for row in test])[:, 1]]
    rules = [row["rules"] for row in test]
    comparisons = {}
    for name, predictions in {"rules": rules, "forest": forest,
                              "combined": [a | b for a, b in zip(rules, forest)]}.items():
        result = scores(test, predictions)
        result["scenarios"] = {}
        for scenario in sorted(runs):
            indices = [i for i, row in enumerate(test) if row["scenario"] == scenario]
            result["scenarios"][scenario] = scores([test[i] for i in indices], [predictions[i] for i in indices])
        comparisons[name] = result
        print(name, result["confusion_matrix"])
    metadata = {"schema": 2, "features": FEATURES, "sklearn": sklearn.__version__, "threshold": threshold,
                "source": rows[0]["source"], "point": "tank_level_pct", "policy": asdict(policy)}
    args.model.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({**metadata, "model": model}, args.model)
    metrics = {**metadata, "model_sha256": hashlib.sha256(args.model.read_bytes()).hexdigest(),
               "input_sha256": {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in args.inputs},
               "train_run_ids": sorted({row["run"] for row in train}), "test_run_ids": sorted(held),
               "train_rows": len(train), "test_rows": len(test), "explicit_labels": sum(row["explicit"] for row in rows),
               "window_resets": resets, "normal_rows": sum(row["label"] == 0 for row in rows),
               "confusion_order": ["normal", "anomaly"], "comparisons": comparisons,
               "scope": "Event decisions before suppression, excluding availability and cross-channel checks. Synthetic patterns repeat across runs. Legacy labels inferred from simulator positions."}
    args.metrics.parent.mkdir(parents=True, exist_ok=True)
    args.metrics.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(args.metrics, len(test), "held-out rows", sorted(held))


if __name__ == "__main__":
    main()
