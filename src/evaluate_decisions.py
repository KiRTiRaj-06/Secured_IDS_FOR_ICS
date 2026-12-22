"""Evaluate matched pre-suppression decisions against independent event labels."""
import argparse
from collections import defaultdict
import json
from pathlib import Path

from .evidence import read_json_lines
from .measurement import epoch


def key(row):
    run, source, stamp = row.get("run_id"), row.get("source"), row.get("timestamp")
    if not run or not source or epoch(stamp) is None or type(row.get("sequence")) is not int:
        raise ValueError("Incomplete decision identity")
    return run, source, row.get("asset_id") or "PLC-T01", row["point"], row["sequence"], stamp, row.get("trace_id")


def score(pairs):
    counts = [[0, 0], [0, 0]]
    for actual, predicted in pairs:
        counts[actual][int(predicted)] += 1
    (tn, fp), (fn, tp) = counts
    return {"rows": len(pairs), "confusion_normal_anomaly": counts,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, type=Path)
    parser.add_argument("--decisions", required=True, nargs="+", type=Path)
    parser.add_argument("--comparisons", nargs="+", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    rejected = []
    events = read_json_lines(args.events, rejected)
    decisions = defaultdict(list)
    for file in args.decisions:
        for row in read_json_lines(file, rejected):
            try:
                identity = key(row)
            except (ValueError, KeyError, TypeError):
                rejected.append({"path": str(file), "reason": "decision lacks a usable identity"})
                continue
            decisions[identity].append(row)
    comparisons = defaultdict(list)
    for file in args.comparisons or []:
        for row in read_json_lines(file, rejected):
            if row.get("trace_id"):
                comparisons[row.get("run_id"), row.get("asset_id"), row["trace_id"]].append(row)
    grouped = defaultdict(list)
    seen = set()
    for event in events:
        label = event.get("label")
        identity = key(event)
        if identity in seen or type(label) is not int or label not in (0, 1):
            raise ValueError("Independent binary labels and unique event identities required")
        seen.add(identity)
        grouped[event["run_id"]].append(event)
    results = {}
    for run, rows in grouped.items():
        rules, paired, model, union = [], [], [], []
        missing = duplicates = excluded = 0
        digests = set()
        baseline, integrity, augmented = [], [], []
        unavailable = 0
        for row in rows:
            matches = decisions[key(row)]
            if not matches:
                missing += 1
                continue
            if len(matches) != 1:
                duplicates += 1
                continue
            d = matches[0]
            if d["quality"] != "fresh" or d["features"] is None or (
                    d.get("value") != row["value"] and not (args.comparisons and row.get("trace_id"))):
                excluded += 1
                continue
            label, hit = row["label"], bool(d["rules"])
            rules.append((label, hit))
            if args.comparisons:
                checks = comparisons.get((run, d["asset_id"], d.get("trace_id")), [])
                if (len(checks) == 1 and checks[0].get("value") == d["value"]
                        and all(checks[0].get(k) == d.get(k) for k in ("process_session", "process_sequence"))
                        and all(checks[0].get(k) in ("matched", "mismatch") for k in ("reference", "historian"))):
                    conflict = any(checks[0][k] == "mismatch" for k in ("reference", "historian"))
                    baseline.append((label, hit))
                    integrity.append((label, conflict))
                    augmented.append((label, hit or conflict))
                else:
                    unavailable += 1
            if d["model_score"] is not None and d.get("model_sha256"):
                digests.add(d["model_sha256"])
                ml = d["model_score"] >= d["model_threshold"]
                paired.append((label, hit))
                model.append((label, ml))
                union.append((label, ml or hit))
        if len(digests) > 1:
            raise ValueError(f"Model changed within {run}")
        results[run] = {"events": len(rows), "missing": missing, "duplicate_keys": duplicates,
                        "ineligible": excluded, "rules_all_eligible": score(rules) if rules else None,
                        "integrity_unavailable": unavailable if args.comparisons else None,
                        "integrity_study": {"rules": score(baseline), "integrity": score(integrity),
                                            "combined": score(augmented),
                                            "extra_true_positives": sum(int(y and not r and a)
                                                for (y, r), (_, a) in zip(baseline, augmented)),
                                            "extra_false_positives": sum(int(not y and not r and a)
                                                for (y, r), (_, a) in zip(baseline, augmented))} if baseline else None,
                        "model_sha256": next(iter(digests), None),
                        "paired": {"rules": score(paired), "model": score(model),
                                   "combined": score(union)} if model else None}
    report = {"runs": results, "rejected": rejected, "unrelated_decision_keys": len(decisions.keys() - seen),
              "scope": "Missing or ambiguous observations are unscored. ML and integrity studies use separate matched subsets. The integrity study requires both comparison stages."}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
