"""Read historical evidence without modifying damaged records."""
import hashlib
import json


def invalid_constant(value):
    raise ValueError(f"Non-finite JSON number {value}")


def read_json_lines(path, rejected):
    records = []
    with path.open("rb") as stream:
        offset = 0
        for number, line in enumerate(stream, 1):
            try:
                value = json.loads(line, parse_constant=invalid_constant)
                if not isinstance(value, dict):
                    raise ValueError("expected JSON object")
                records.append(value)
            except (ValueError, RecursionError) as exc:
                rejected.append({"path": str(path), "line": number, "offset": offset,
                                 "sha256": hashlib.sha256(line).hexdigest(), "reason": str(exc)})
            offset += len(line)
    return records


def attributed_run(row):
    evidence = row.get("evidence")
    nested = evidence.get("attack_run_id") if isinstance(evidence, dict) else None
    return nested or row.get("attack_run_id") or row.get("run_id")


def synthetic_label(event, position):
    scenario = event["scenario"]
    onset = {"benign": None, "replay": 2, "fdi": 5, "flood": 1}[scenario]
    return int(onset is not None and position >= onset)
