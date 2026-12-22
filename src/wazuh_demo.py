"""Fixed synthetic events for validating the local Wazuh delivery path."""
from datetime import datetime, timezone
import re

CASES = {
    "DEMO-MQTT-FDI": "MQTT false-data injection",
    "DEMO-MQTT-REPLAY": "MQTT telemetry replay",
    "DEMO-MQTT-RATE": "MQTT bounded flood",
    "DEMO-MQTT-ACL": "MQTT restricted-topic publish",
    "DEMO-DNP3-RESTART": "DNP3 suspicious restart request",
    "DEMO-DNP3-RATE": "DNP3 bounded request flood",
}


def event(case, run):
    if case not in CASES or not re.fullmatch(r"validation-[a-f0-9]{32}", run):
        raise ValueError("Unknown fixture")
    return dict(schema_version=1, sensor="python-ids", scenario="wazuh-demo",
                synthetic="yes", severity="low", rule_id=case, run_id=run,
                event_id=run.removeprefix("validation-"),
                timestamp=datetime.now(timezone.utc).isoformat(),
                evidence={"description": "Synthetic delivery check - " + CASES[case]})


def confirmation(snapshot, case, event_id):
    for proof in snapshot.get("proofs", []):
        if (proof.get("event_id") == event_id and proof.get("rule_id") == case
                and proof.get("document") and proof.get("manager") in ("100500", "100548")):
            return proof
