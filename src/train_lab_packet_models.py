"""Train and compare experimental packet models without changing live alerts."""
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

from .live_packet_ml import Scorer


def metrics(labels, predictions):
    matrix = confusion_matrix(labels, predictions, labels=[False, True])
    tn, fp, fn, tp = map(int, matrix.ravel())
    precision, recall, f1, _ = precision_recall_fscore_support(
        labels, predictions, average="binary", zero_division=0)
    return dict(tn=tn, fp=fp, fn=fn, tp=tp, precision=precision, recall=recall, f1=f1,
                false_positive_rate=fp / (tn + fp) if tn + fp else None)


def external(path, columns, protocol):
    frame = pd.read_csv(path, low_memory=False)
    target = " Label" if protocol == "dnp3" else "target"
    values = frame[columns].apply(pd.to_numeric, errors="coerce")
    return values.where(values.abs() <= 3e38), ~frame[target].str.strip().str.lower().isin({"normal", "legitimate"})


def train(protocol, files, rows, output):
    previous = Scorer(protocol)
    columns = previous.columns
    subset = sorted((row for row in rows if row["protocol"] == protocol), key=lambda row: row["observed_at"])
    if not subset:
        raise ValueError(f"{protocol}: no baseline observations")
    start, end = subset[0]["observed_at"], subset[-1]["observed_at"]
    sessions = list(dict.fromkeys(row["session"] for row in subset))
    # Keep overlapping DNP3 windows out of both sides. The lab portion is
    # chronological within one run, so it cannot establish cross-run accuracy.
    gap = 120 if protocol == "dnp3" else 2
    split = (start + end - gap) / 2
    if len(sessions) > 1:
        test_rows = [row for row in subset if row["session"] == sessions[-1]]
        first_test_at = test_rows[0]["observed_at"]
        fit_rows = [row for row in subset if row["session"] != sessions[-1]
                    and row["observed_at"] < first_test_at - gap]
    else:
        fit_rows = [row for row in subset if row["observed_at"] <= split]
        test_rows = [row for row in subset if row["observed_at"] > split + gap]
    if len(fit_rows) < 3 or len(test_rows) < 2:
        raise ValueError(f"{protocol}: collect more baseline data ({len(fit_rows)} fit, {len(test_rows)} test)")

    def lab_frame(selected):
        return pd.DataFrame([row["features"] for row in selected]).rename(
            columns={column.strip(): column for column in columns})[columns]

    lab_fit, lab_test = lab_frame(fit_rows), lab_frame(test_rows)
    train_x, train_y = external(files[0], columns, protocol)
    test_x, test_y = external(files[1], columns, protocol)
    train_hash = pd.util.hash_pandas_object(train_x, index=False).to_numpy()
    # All identical feature vectors belong to the same partition. Keep the
    # supplied test split, excluding vectors seen during training/validation.
    train_bin = train_hash % 10
    unique_test = ~pd.util.hash_pandas_object(test_x, index=False).isin(train_hash)
    test_x, test_y = test_x.loc[unique_test], test_y.loc[unique_test]
    validation_x, validation_y = train_x.loc[train_bin >= 8], train_y.loc[train_bin >= 8]
    # Packet IDs are assigned per subscriber session and advance monotonically
    # during normal operation. Including them lets the model learn session age.
    candidate_columns = [column for column in columns if column != "mqtt.msgid"]
    sizes = []
    forest = None
    for bins in (2, 4, 8):
        included = train_bin < bins
        features = pd.concat([train_x.loc[included], lab_fit], ignore_index=True)
        labels = np.r_[train_y.loc[included].to_numpy(), np.zeros(len(lab_fit), dtype=bool)]
        # Treat the lab as a distinct domain. Assign a fixed fraction of the
        # source training weight to the target normal examples.
        weights = np.r_[np.ones(included.sum()), np.full(len(lab_fit), included.sum() * 0.2 / len(lab_fit))]
        forest = make_pipeline(SimpleImputer(strategy="median"),
                               RandomForestClassifier(n_estimators=150, min_samples_leaf=5,
                                                      class_weight="balanced", random_state=42, n_jobs=2))
        forest.fit(features[candidate_columns], labels, randomforestclassifier__sample_weight=weights)
        sizes.append({"external_rows": int(included.sum()),
                      **metrics(validation_y, forest.predict(validation_x[candidate_columns]))})

    # Fit exclusively on known normal target traffic. Small target samples
    # give a preliminary cutoff, to be recalibrated on independent lab runs.
    normal_fit = lab_fit.iloc[:max(2, int(len(lab_fit) * .7))]
    normal_calibration = lab_fit.iloc[len(normal_fit):]
    isolation = IsolationForest(n_estimators=150, random_state=42, n_jobs=2)
    isolation.fit(normal_fit[candidate_columns])
    cutoff = float(np.quantile(-isolation.score_samples(normal_calibration[candidate_columns]), .99))
    def old(frame):
        return ~np.isin(previous.pipeline.predict(frame), ["NORMAL", "legitimate"])

    def unknown(frame):
        return -isolation.score_samples(frame[candidate_columns]) > cutoff

    def retrained(frame):
        return forest.predict(frame[candidate_columns])

    result = dict(external_test_rows=len(test_x), excluded_duplicate_test_rows=int((~unique_test).sum()),
                  lab_fit_rows=len(lab_fit), lab_test_rows=len(lab_test), isolation_fit_rows=len(normal_fit),
                  isolation_calibration_rows=len(normal_calibration),
                  excluded_lab_gap_rows=len(subset) - len(lab_fit) - len(lab_test), lab_gap_seconds=gap,
                  lab_sessions=sessions,
                  learning_curve=sizes, isolation_cutoff=cutoff)
    for name, predict in (("previous_raw", old), ("retrained", retrained), ("isolation_forest", unknown)):
        result[name] = {"external_holdout": metrics(test_y, predict(test_x)),
                        "live_normal_holdout": metrics(np.zeros(len(lab_test), dtype=bool), predict(lab_test))}
    joblib.dump(dict(forest=forest, isolation=isolation, isolation_cutoff=cutoff, features=candidate_columns),
                output / f"{protocol}-lab-candidate.joblib")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("dnp3", "mqtt"):
        parser.add_argument(f"--{name}", nargs=2, type=Path, required=True)
    parser.add_argument("--baseline", nargs="+", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for path in args.baseline for line in path.read_text(encoding="utf8").splitlines()]
    if any(row["label"] != "normal" for row in rows):
        raise ValueError("The lab baseline must contain only labeled normal observations")
    args.output.mkdir(parents=True, exist_ok=True)
    report = {name: train(name, getattr(args, name), rows, args.output) for name in ("dnp3", "mqtt")}
    (args.output / "comparison.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")


if __name__ == "__main__":
    main()
