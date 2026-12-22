"""Evaluate manifest-backed lab runs without overstating unavailable metrics."""

from __future__ import annotations

import argparse
import json
from statistics import median
from math import ceil
from .measurement import epoch
from .evidence import read_json_lines, attributed_run, synthetic_label
from pathlib import Path
from typing import Any


def scenario_rules(directory, scenario):
    name = "false-data-injection" if scenario == "fdi" else scenario
    if not name or not name.replace("-", "").isalnum():
        raise ValueError("Invalid scenario")
    path = directory / f"{name}.json"
    spec = json.loads(path.read_text(encoding="utf-8"))
    expected = spec.get("expected_rules")
    if (spec.get("id") != name or not isinstance(expected, list)
            or not all(isinstance(rule, str) and rule for rule in expected)
            or (not expected and name != "benign")):
        raise ValueError(f"Missing or inconsistent scenario expectations in {path}")
    return expected


def archived_runs(events):
    """Reconstruct unique legacy groups. Flag reused identifiers as ambiguous."""
    groups = {}
    for event in events:
        if event.get("source") == "simulated-outstation" and event.get("run_id"):
            groups.setdefault(event["run_id"], []).append(event)
    for run_id, rows in sorted(groups.items()):
        times = [epoch(row.get("timestamp")) for row in rows]
        ambiguous = (None in times or len({row["scenario"] for row in rows}) != 1
                     or any(b < a or b - a > 5 for a, b in zip(times, times[1:]))
                     or any(b["sequence"] == 1 and a["sequence"] > 1 for a, b in zip(rows, rows[1:])))
        yield {"run_id": run_id, "scenario": rows[0]["scenario"],
               "status": "ambiguous" if ambiguous else "reconstructed"}


def markdown_table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    lines.extend("| " + " | ".join(str(cell).replace("|", "\\|") for cell in row) + " |" for row in rows)
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--historical", action="store_true", help="Reconstruct historical simulator groups only")
    parser.add_argument("--manifests", type=Path, default=Path("data/manifests"))
    parser.add_argument("--scenarios", type=Path, default=Path("scenarios"))
    parser.add_argument("--events", type=Path, default=Path("output/events.jsonl"))
    parser.add_argument("--alerts", type=Path, default=Path("output/alerts.jsonl"))
    parser.add_argument("--output", type=Path, default=Path("reports/experiment-evaluation.md"))
    parser.add_argument("--json-output", type=Path, default=Path("reports/experiment-evaluation.json"))
    args = parser.parse_args()

    rejected = []
    events = read_json_lines(args.events, rejected)
    alerts = read_json_lines(args.alerts, rejected)
    if args.historical:
        manifests = list(archived_runs(events))
    else:
        manifests = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(args.manifests.glob("*.json"))]
    if not manifests:
        raise SystemExit("No manifests available. Use --historical only for archived simulator evidence.")
    retained = [t for a in alerts if (t := epoch(a.get("timestamp"))) is not None]
    results = []
    seen = set()
    expected_total = expected_matched = benign_runs = benign_alerts = 0
    benign_seconds = 0
    for manifest in manifests:
        run_id, scenario = manifest["run_id"], manifest["scenario"]
        if not isinstance(run_id, str) or not run_id.strip() or run_id in seen:
            raise ValueError(f"Invalid or repeated identifier {run_id}")
        seen.add(run_id)
        expected = scenario_rules(args.scenarios, scenario)
        run_events = [e for e in events if attributed_run(e) == run_id]
        run_alerts = [a for a in alerts if attributed_run(a) == run_id]
        status = manifest.get("status", "incomplete")
        onset = epoch(manifest.get("onset"))
        if (not run_events or manifest.get("events", len(run_events)) != len(run_events)
                or any(epoch(e.get("timestamp")) is None or e.get("scenario") not in
                       {scenario, "fdi" if scenario == "false-data-injection" else scenario} for e in run_events)):
            status = "incomplete"
        if status == "reconstructed":
            onset = next((epoch(e["timestamp"]) for i, e in enumerate(run_events, 1)
                          if (e["label"] if "label" in e else synthetic_label(e, i)) == 1), None)
        usable = status in {"finished", "reconstructed"} and (not expected or onset is not None)
        if not usable and status in {"finished", "reconstructed"}:
            status = "missing onset"
        times = [epoch(e["timestamp"]) for e in run_events] if usable else []
        if args.historical and usable and (not retained or min(times) < min(retained) or max(times) > max(retained)):
            usable, status = False, "outside retained alert period"
        if usable and expected and not min(times) <= onset <= max(times):
            usable, status = False, "onset outside evidence"
        observations = [(a.get("rule_id"), epoch(a.get("timestamp"))) for a in run_alerts]
        eligible = [(rule, stamp) for rule, stamp in observations if usable and stamp is not None
                    and (onset is None or stamp >= onset) and isinstance(rule, str)]
        observed = sorted({rule for rule, stamp in eligible})
        matched = sorted(set(expected) & set(observed))
        delays = [stamp - onset for rule, stamp in eligible if rule in matched]
        if usable:
            expected_total += len(expected)
            expected_matched += len(matched)
            if scenario == "benign":
                benign_runs += 1
                benign_alerts += len(run_alerts)
                benign_seconds += max(times) - min(times)
        results.append({"run_id": run_id, "scenario": scenario, "status": status,
            "events": len(run_events), "alerts": len(run_alerts), "expected_rules": expected,
            "observed_rules": observed, "matched_rules": matched,
            "rule_coverage": round(len(matched) / len(expected), 3) if expected and usable else None,
            "detection_delay_seconds": round(min(delays), 6) if delays else None})
    latency = sorted(row["detection_delay_seconds"] for row in results if row["detection_delay_seconds"] is not None)
    summary = {
        "manifest_count": len(results), "historical_reconstruction": args.historical,
        "events_source": str(args.events), "alerts_source": str(args.alerts), "rejected": rejected,
        "unattributed_alerts": sum(not attributed_run(row) for row in alerts),
        "expected_rule_coverage": round(expected_matched / expected_total, 3) if expected_total else None,
        "benign_alerts_per_run": round(benign_alerts / benign_runs, 3) if benign_runs else None,
        "benign_observed_seconds": round(benign_seconds, 3),
        "benign_alerts_per_hour": round(benign_alerts * 3600 / benign_seconds, 3) if benign_seconds >= 3600 else None,
        "latency_count": len(latency), "median_seconds": median(latency) if latency else None,
        "p95_seconds": latency[ceil(.95 * len(latency)) - 1] if latency else None,
        "notes": [
            "The retained alert period uses the earliest and latest timestamp in the file. Gaps inside that period are possible.",
            "Exact run identity only. Nested attack IDs take precedence. Unattributed alerts are excluded.",
            "UTC event time to the first expected finding at or after onset. Clock uncertainty is unmeasured.",
            "Ambiguous or incomplete runs are excluded. Misses have no delay. Hourly rates require one hour of benign exposure.",
            "Historical groups use inferred simulator labels and lack independent session manifests." if args.historical else
            "A completed publisher run does not establish downstream delivery. Inspect detector coverage separately.",
        ], "runs": results,
    }
    rows = [[run["run_id"], run["scenario"], run["status"], run["events"], run["alerts"], ", ".join(run["matched_rules"]) or "-", run["rule_coverage"] if run["rule_coverage"] is not None else "n/a", run["detection_delay_seconds"] if run["detection_delay_seconds"] is not None else "n/a"] for run in results]
    markdown = "\n".join([
        "# Experiment Evaluation", "",
        markdown_table(["Run ID", "Scenario", "Status", "Events", "Alerts", "Matched rules", "Rule coverage", "Detection delay (s)"], rows), "",
        "## Aggregate", "",
        f"- Expected-rule coverage: {summary['expected_rule_coverage'] if summary['expected_rule_coverage'] is not None else 'n/a'}",
        f"- Benign alerts per run: {summary['benign_alerts_per_run'] if summary['benign_alerts_per_run'] is not None else 'n/a'}", "",
        f"- Latency in seconds for {len(latency)} detections, median {summary['median_seconds']}, nearest-rank p95 {summary['p95_seconds']}",
        f"- Benign exposure {summary['benign_observed_seconds']} seconds. Hourly alert rate {summary['benign_alerts_per_hour'] if summary['benign_alerts_per_hour'] is not None else 'unavailable'}.",
        f"- Excluded {len(rejected)} malformed record(s). {summary['unattributed_alerts']} alerts lack a run identifier.", "",
        "## Measurement Notes", "", *[f"- {note}" for note in summary["notes"]], "",
    ])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.json_output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(markdown, encoding="utf-8")
    args.json_output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {args.output} and {args.json_output}")


if __name__ == "__main__":
    main()
