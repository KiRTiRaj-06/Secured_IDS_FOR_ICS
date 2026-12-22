"""Summarize which expected scenario rules appeared in a run's JSONL alerts."""

from __future__ import annotations

import argparse
import json
from .evidence import attributed_run, read_json_lines
from collections import Counter
from pathlib import Path


def load_json(path: Path) -> dict[str, object]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"Expected an object: {path}")
    return value


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--scenario", required=True, type=Path)
    parser.add_argument("--alerts", required=True, type=Path)
    parser.add_argument("--output", type=Path, default=Path("reports/scenario-evaluation.json"))
    args = parser.parse_args()
    scenario = load_json(args.scenario)
    expected = set(scenario.get("expected_rules", []))
    counts: Counter[str] = Counter()
    rejected = []
    if not args.run_id.strip() or "expected_rules" not in scenario:
        raise ValueError("Require a run identifier and a scenario with explicit expectations")
    for alert in read_json_lines(args.alerts, rejected):
        if attributed_run(alert) == args.run_id and isinstance(alert.get("rule_id"), str):
            counts[alert["rule_id"]] += 1
    observed = set(counts)
    result = {
        "run_id": args.run_id, "rejected": rejected,
        "scenario": scenario.get("id"),
        "expected_rules": sorted(expected),
        "observed_rule_counts": dict(sorted(counts.items())),
        "matched_expected_rules": sorted(expected & observed),
        "missing_expected_rules": sorted(expected - observed),
        "unexpected_rules": sorted(observed - expected),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
