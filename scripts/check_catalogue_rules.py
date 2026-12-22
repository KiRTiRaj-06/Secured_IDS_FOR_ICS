"""Check catalogue mappings against the project's Wazuh XML and retained local evidence."""
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
MAPPINGS = ROOT / "config/wazuh/local_rules.xml"
CATALOGUE = ROOT / "attack-console/catalogue.json"
STATIC_FIELDS = {"user", "srcuser", "dstuser", "srcip", "dstip", "srcport", "dstport",
                 "protocol", "action", "id", "url", "data", "extra_data", "status", "system_name"}
PARENT_RULES = {"100500", "100510", "100511", "100512", "100520", "100526", "100528"}
NON_CASE = {
    "100548": "Synthetic Wazuh delivery check",
    "100505": "Telemetry model score",
    "100521": "Offline Zeek control-source finding (live relay uses 100527)",
    "100522": "DNP3 model score",
    "100523": "MQTT model score",
    "100525": "DNP3 traffic observation",
    "100537": "Communication recovery",
    "100543": "Accepted process command",
    "100544": "HTTP receipt observation",
    "100547": "HTTP model score",
}


def load_conditions(xml):
    rules = {node.attrib["id"]: node for node in xml.findall("rule")}
    if len(rules) != len(xml.findall("rule")):
        raise ValueError("Duplicate Wazuh rule IDs")
    def fields(number):
        node = rules[number]
        inherited = fields(node.findtext("if_sid")) if node.find("if_sid") is not None else []
        dynamic = []
        for field in node.findall("field"):
            name = field.attrib["name"]
            if name in STATIC_FIELDS:
                raise ValueError(f"Wazuh rule {number} uses static field {name} in a <field> tag")
            dynamic.append((name, re.compile(field.text)))
        static = [(child.tag, re.compile(child.text)) for child in node if child.tag in STATIC_FIELDS]
        return inherited + dynamic + static
    return {number: fields(number) for number in rules}


def audit():
    conditions = load_conditions(ElementTree.parse(MAPPINGS))
    cases = json.loads(CATALOGUE.read_bytes())
    priority = {case["id"] for case in cases if case["priority"]}
    if len(priority) != 10 or len(cases) != len({case["id"] for case in cases}):
        raise ValueError("Invalid priority or duplicate case IDs")
    mapped = set()
    candidates = defaultdict(set)
    for case in cases:
        if set(case["rules"]) != set(case["wazuh"]):
            raise ValueError(f"Incomplete mapping for {case['id']}")
        for local, numbers in case["wazuh"].items():
            for number in numbers:
                patterns = [pattern for name, pattern in conditions[number] if name == "rule_id"]
                if not patterns or not all(pattern.fullmatch(local) for pattern in patterns):
                    raise ValueError(f"XML rule {number} does not cover {local}")
                candidates[local].add(number)
                mapped.add(number)
    uncovered = set(conditions) ^ (mapped | PARENT_RULES | NON_CASE.keys())
    if uncovered:
        raise ValueError(f"Check coverage or non-case classification for {sorted(uncovered)}")

    counts, validation, example = Counter(), Counter(), {}
    malformed = 0
    files = [ROOT / "output" / name for name in ("alerts.jsonl.previous", "alerts.jsonl")]
    if not files[-1].is_file():
        raise FileNotFoundError(files[-1])
    for path in files:
        if not path.is_file():
            continue
        with path.open("rb") as stream:
            for line in stream:
                try:
                    record = json.loads(line)
                except ValueError:
                    malformed += 1
                    continue
                if not isinstance(record, dict) or not record.get("event_id"):
                    continue
                local = record.get("rule_id")
                for number in candidates.get(local, ()):
                    if all(pattern.fullmatch(str(record.get(name, ""))) for name, pattern in conditions[number]):
                        pair = local, number
                        counts[pair] += 1
                        validation[pair] += record.get("scenario") == "detector-validation"
                        example[pair] = record["event_id"]
    rows = []
    for case in cases:
        matches = []
        for local, numbers in case["wazuh"].items():
            for number in numbers:
                key = local, number
                matches.append(dict(rule_id=local, wazuh=number, records=counts[key],
                                    detector_validations=validation[key], example=example.get(key)))
        rows.append(dict(case_id=case["id"], title=case["title"], priority=case["priority"], matches=matches))
    return dict(manager_rules=len(conditions), parent_rules=sorted(PARENT_RULES),
                other_classifications=NON_CASE, malformed_lines=malformed, cases=rows)


if __name__ == "__main__":
    json.dump(audit(), sys.stdout, ensure_ascii=True, indent=2)
    print()
