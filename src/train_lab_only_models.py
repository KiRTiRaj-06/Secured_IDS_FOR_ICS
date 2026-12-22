"""Train packet anomaly models from lab-collected baseline JSONL only.

No external datasets and no previous model are required. This fits an
Isolation Forest on normal lab windows and (optionally) a Random Forest when
labeled anomaly rows are present in the input.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from sklearn.pipeline import make_pipeline


class IsolationWithImputer:
    """Picklable wrapper compatible with evaluate_lab_readiness.py."""

    def __init__(self, imputer, model):
        self.imputer = imputer
        self.model = model

    def score_samples(self, frame):
        return self.model.score_samples(self.imputer.transform(frame))

    def predict(self, frame):
        return self.model.predict(self.imputer.transform(frame))

    def anomaly(self, frame):
        """Return the internal IsolationForest +/-1 prediction without thresholding."""
        return self.model.predict(self.imputer.transform(frame))


def metrics(labels, predictions):
    matrix = confusion_matrix(labels, predictions, labels=[False, True])
    tn, fp, fn, tp = map(int, matrix.ravel())
    precision, recall, f1, _ = precision_recall_fscore_support(
        labels, predictions, average="binary", zero_division=0)
    return dict(tn=tn, fp=fp, fn=fn, tp=tp, precision=precision, recall=recall, f1=f1,
                false_positive_rate=fp / (tn + fp) if tn + fp else None)


def select_columns(protocol: str, rows: list[dict]) -> list[str]:
    columns = list(rows[0]["features"].keys())
    if protocol == "mqtt":
        # Session-monotonic packet IDs leak session age, not behavior.
        columns = [column for column in columns if column != "mqtt.msgid"]
    return columns


def frame(rows: list[dict], columns: list[str]) -> pd.DataFrame:
    return pd.DataFrame([{column: row["features"].get(column) for column in columns} for row in rows], columns=columns)


def train(protocol: str, rows: list[dict], output: Path, contamination: float) -> dict:
    subset = sorted((row for row in rows if row["protocol"] == protocol), key=lambda row: row["observed_at"])
    if not subset:
        raise ValueError(f"{protocol}: no observations found")
    labels = {row.get("label", "normal") for row in subset}
    unknown = labels - {"normal", "anomaly"}
    if unknown:
        raise ValueError(f"{protocol}: unsupported labels {sorted(unknown)}")

    columns = select_columns(protocol, subset)
    sessions = list(dict.fromkeys(row["session"] for row in subset))
    start, end = subset[0]["observed_at"], subset[-1]["observed_at"]
    widths = {row.get("window_seconds") for row in subset}
    if len(widths) != 1:
        raise ValueError(f"{protocol}: do not mix fixed window sizes or rolling and fixed windows")
    width = widths.pop()
    gap = (width or 120) if protocol == "dnp3" else 2
    if width and any(b["observed_at"] - a["observed_at"] < width for a, b in zip(subset, subset[1:])):
        raise ValueError("Fixed windows must be disjoint. Check for repeated or overlapping captures.")

    # Hold out the newest session when possible; otherwise hold out a time tail.
    if len(sessions) > 1:
        test_rows = [row for row in subset if row["session"] == sessions[-1]]
        first_test_at = test_rows[0]["observed_at"]
        fit_rows = [row for row in subset if row["session"] != sessions[-1]
                    and row["observed_at"] < first_test_at - gap]
    else:
        split = (start + end - gap) / 2
        fit_rows = [row for row in subset if row["observed_at"] <= split]
        test_rows = [row for row in subset if row["observed_at"] > split + gap]

    labeled_train = fit_rows
    fit_rows = [row for row in fit_rows if row.get("label", "normal") == "normal"]
    if len(fit_rows) < 20:
        raise ValueError(f"{protocol}: need at least 20 normal training rows ({len(fit_rows)} found)")
    if len(test_rows) < 5:
        raise ValueError(f"{protocol}: need at least 5 held-out rows ({len(test_rows)} found)")

    test_x = frame(test_rows, columns)
    test_y = [row.get("label", "normal") == "anomaly" for row in test_rows]

    # Isolation Forest: learn normal lab behavior only.
    if width and len(sessions) >= 3:
        calibration_rows = [row for row in fit_rows if row["session"] == sessions[-2]]
        train_rows = [row for row in fit_rows if row["session"] != sessions[-2]]
    else:
        boundary = int(len(fit_rows) * 0.7)
        calibration_rows = fit_rows[boundary:]
        train_rows = [row for row in fit_rows[:boundary]
                      if row["observed_at"] <= calibration_rows[0]["observed_at"] - gap]
    if len(train_rows) < 10 or len(calibration_rows) < 5:
        raise ValueError(f"{protocol}: insufficient separate fit and calibration data")
    train_x, calibration = frame(train_rows, columns), frame(calibration_rows, columns)
    isolation = make_pipeline(SimpleImputer(strategy="median"),
                              IsolationForest(n_estimators=200, contamination=contamination,
                                              random_state=42, n_jobs=2))
    isolation.fit(train_x)
    # Keep a small false-positive budget on normal calibration windows.
    scores = -isolation.score_samples(calibration)
    cutoff = float(np.quantile(scores, 1 - contamination))

    isolation_pred = (-isolation.score_samples(test_x) > cutoff)

    report = {
        "protocol": protocol,
        "rows_total": len(subset),
        "rows_fit_normal": len(fit_rows),
        "isolation_training_rows": len(train_x),
        "calibration_rows": len(calibration),
        "calibration_sessions": sorted({row["session"] for row in calibration_rows}),
        "training_sessions": sorted({row["session"] for row in train_rows}),
        "test_sessions": sorted({row["session"] for row in test_rows}),
        "window_seconds": width,
        "rows_test": len(test_rows),
        "sessions": sessions,
        "gap_seconds": gap,
        "features": columns,
        "isolation_cutoff": cutoff,
        "isolation_forest": {
            "live_normal_holdout": metrics(test_y, isolation_pred),
        },
    }

    # Supervised RF only when labeled anomalies are present.
    has_both = {row.get("label", "normal") for row in labeled_train} == {"normal", "anomaly"}
    if has_both:
        forest = make_pipeline(SimpleImputer(strategy="median"),
                               RandomForestClassifier(n_estimators=200, min_samples_leaf=2,
                                                      class_weight="balanced", random_state=42, n_jobs=2))
        forest.fit(frame(labeled_train, columns), [row.get("label", "normal") == "anomaly" for row in labeled_train])
        report["random_forest"] = {
            "live_holdout": metrics(test_y, forest.predict(test_x)),
            "train_rows": len(labeled_train),
        }
    else:
        forest = None
        report["random_forest"] = {
            "status": "not_trained_no_anomaly_labels",
            "note": "Supervised training needs both normal and anomalous examples.",
        }

    joblib.dump({
        "forest": forest,
        "isolation": isolation,
        "isolation_cutoff": cutoff,
        "features": columns,
        "protocol": protocol,
        "window_seconds": width,
        "model_kind": "lab-only",
    }, output / f"{protocol}-lab-candidate.joblib")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", nargs="+", required=True, type=Path,
                        help="Lab baseline JSONL files from collect_packet_baseline")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--contamination", type=float, default=0.01,
                        help="Expected anomaly fraction in normal training data (default: 0.01)")
    args = parser.parse_args()

    rows = []
    for path in args.baseline:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
    if not rows:
        raise ValueError("No baseline rows loaded")

    args.output.mkdir(parents=True, exist_ok=True)
    report = {}
    for protocol in ("dnp3", "mqtt"):
        protocol_rows = [row for row in rows if row.get("protocol") == protocol]
        if protocol_rows:
            report[protocol] = train(protocol, protocol_rows, args.output, args.contamination)
        else:
            report[protocol] = {"status": "skipped_no_rows"}

    (args.output / "comparison.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
